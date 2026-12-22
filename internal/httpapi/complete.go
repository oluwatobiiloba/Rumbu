package httpapi

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/token"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

// directFits reports whether a direct token is within the rules in force now.
// A limit that the token does not carry counts as wider than any rule's.
func (s *server) directFits(ev access.Eval, class backend.Class, u token.Upload) bool {
	return s.tokens.Caps.Allows(class, u.Lifetime(), ev.SignedURLMaxTTL.Value) &&
		(!ev.MaxBytes.Set || (u.MaxBytes > 0 && u.MaxBytes <= ev.MaxBytes.Value)) &&
		(len(ev.AllowedTypes) == 0 || (len(u.Types) > 0 && typesAllowed(ev, u.Types)))
}

// completeUpload is POST /v1/u/{token}/complete: it checks what a direct
// upload stored and then applies the visibility its token was minted with. A
// single PUT has nothing to say here, so a body is ignored. The work finishes
// on the server when the client leaves.
func (s *server) completeUpload(w http.ResponseWriter, r *http.Request) {
	u, actor, ok := s.uploadToken(w, r, token.Direct)
	if !ok {
		return
	}
	o := &objReq{actor: actor, store: u.Store, be: s.stores[u.Store], pol: s.policy(u.Store), k: u.Key, objectID: u.ObjectID}
	setObject(r, o.store, o.k)
	ev := o.pol.Evaluate(o.k)
	stamped := o.pol.Effective(o.k, backend.Meta{Class: u.Class})
	if o.be == nil || o.k.IsReserved() || o.k.IsFolderMarker() || u.UploadID != "" || !s.directFits(ev, stamped.Class, u) {
		s.refuseToken(w, r, s.objRecord(r, o, "", "", ""), CodeTokenInvalid)
		return
	}

	ctx, cancel := detached(r)
	defer cancel()
	o.detached = true
	res, err := s.transfer.Complete(ctx, o.be, o.pol, o.k, transfer.Direct{
		ObjectID: u.ObjectID, Class: u.Class, Visibility: u.Visibility,
		MaxBytes: u.MaxBytes, Size: u.Size, SizeSet: u.SizeSet, Types: u.Types,
		ClassOK: func(cls backend.Class) bool {
			return s.tokens.Caps.Allows(cls, u.Lifetime(), ev.SignedURLMaxTTL.Value)
		},
	})
	switch {
	case errors.Is(err, transfer.ErrClassRaised):
		s.refuseToken(w, r, s.objRecord(r, o, "", "", ""), CodeTokenInvalid)
		return
	case err != nil:
		s.copyFail(w, r, o, audit.EventObjectWrite, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectWrite, audit.OutcomeAllow, "")
	rec.Class, rec.Visibility = res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)
	s.forgetPublic(o.store, o.k, res.Visibility)
	s.objectCreated(r, o, res, slog.String("bound_meta", u.BoundMeta))

	out, err := objectInfoJSON(o.k, res.Info, res.Meta.ID)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeObjectInfo(w, http.StatusOK, out)
}
