package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/token"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

// downloadID names a signed URL in audit records: its mint and every use.
func downloadID(tok string) string { return key.Sum("tok|" + tok) }

// getSignedDownload is GET /v1/d/{token}. The token proves what was allowed at
// mint; every use is checked again against the rules and the object as they
// are now, and a token that is over a limit is refused, never trimmed
// (ADR 0012 section 3).
func (s *server) getSignedDownload(w http.ResponseWriter, r *http.Request) {
	raw := chi.URLParam(r, "token")
	d, err := s.tokens.Ring.VerifyDownload(raw)
	// The hash names every use of one URL. A token that did not verify is the
	// client's own text, so it names nobody.
	actor := audit.Actor{Type: actorSignedURL}
	if err == nil || errors.Is(err, token.ErrExpired) {
		actor.ID = downloadID(raw)
	}
	if err != nil {
		s.refuseToken(w, r, s.recordAs(r, actor, "", "", "", ""), tokenCode(err))
		return
	}

	o := &objReq{actor: actor, store: d.Store, be: s.stores[d.Store], pol: s.policy(d.Store), k: d.Key}
	setObject(r, o.store, o.k)
	ruleMax := o.pol.Evaluate(o.k).SignedURLMaxTTL.Value
	if o.be == nil || o.checkName(o.k, nil) != nil || o.k.IsReserved() || o.k.IsFolderMarker() || !s.tokens.Caps.Allows(d.Class, d.Lifetime(), ruleMax) {
		s.refuseToken(w, r, s.objRecord(r, o, "", "", ""), CodeTokenInvalid)
		return
	}
	// allowed judges one description of the object, and answers a refusal.
	allowed := func(info backend.ObjectInfo) bool {
		meta := backend.DecodeMeta(info.Metadata)
		eff := o.pol.Effective(o.k, meta)
		o.objectID = meta.ID
		if s.tokens.Caps.Allows(eff.Class, d.Lifetime(), ruleMax) {
			return true
		}
		rec := s.objRecord(r, o, "", "", "")
		rec.Class, rec.Visibility = eff.Class.String(), eff.Visibility.String()
		s.refuseToken(w, r, rec, CodeTokenInvalid)
		return false
	}

	info, err := s.transfer.Head(r.Context(), o.be, o.k, backend.Conditions{})
	if err != nil {
		s.fail(w, r, o, audit.EventURLRedeem, err)
		return
	}
	if !allowed(info) {
		return
	}
	var opts backend.GetOptions
	start, end, res := transfer.ResolveRange(r.Header, info)
	switch res {
	case transfer.RangeUnsatisfiable:
		w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(info.Size, 10))
		writeProblem(w, r, CodeRangeNotSatisfiable, "The range cannot be satisfied.")
		return
	case transfer.RangeOK:
		opts.Range = transfer.ByteRange{Start: start, End: end}.Header()
	case transfer.RangeNone:
	}
	obj, err := s.transfer.Open(r.Context(), o.be, o.k, info, opts)
	if err != nil {
		s.fail(w, r, o, audit.EventURLRedeem, err)
		return
	}
	defer func() { _ = obj.Body.Close() }()
	// The object may have changed since the HEAD. Raising a class rewrites
	// metadata only and can leave the ETag as it was, so the object about to
	// be sent is judged on its own metadata.
	if !allowed(obj.Info) {
		return
	}
	eff, _ := objectHeaders(w, o.pol, o.k, obj.Info)
	w.Header().Set("Content-Disposition", access.SignedDisposition(
		eff.Class, w.Header().Get("Content-Type"), backend.DecodeMeta(obj.Info.Metadata).Filename, d.Inline))
	failed := s.sendObject(w, r, obj)

	rec := s.objRecord(r, o, audit.EventURLRedeem, audit.OutcomeAllow, "")
	rec.Class, rec.Visibility = eff.Class.String(), eff.Visibility.String()
	if failed {
		rec.Outcome, rec.Reason = audit.OutcomeError, string(CodeBackendUnavailable)
	}
	s.audit.Emit(rec)
}
