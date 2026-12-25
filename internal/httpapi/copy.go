package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

// maxCopyBody is the JSON limit of copyObject and moveObject.
const maxCopyBody = 16 << 10

// copyBody is the request of copyObject and moveObject (spec schema CopyRequest).
type copyBody struct {
	SourceKey      string `json:"source_key"`
	DestinationKey string `json:"destination_key"`
}

// copyObject is POST /v1/stores/{store}/copy.
func (s *server) copyObject(w http.ResponseWriter, r *http.Request) {
	s.copyOrMove(w, r, false)
}

// moveObject is POST /v1/stores/{store}/move.
func (s *server) moveObject(w http.ResponseWriter, r *http.Request) {
	s.copyOrMove(w, r, true)
}

// copyOrMove runs the check order: scopes and store (steps 1 to 3), the body
// (4), key grammar (5), reserved prefix (6) and credential prefix (7), each
// for the source and then the destination, the same-key rule (8), the
// capability (9) and the one service call (10). Idempotency-Key is accepted
// and ignored (R82).
func (s *server) copyOrMove(w http.ResponseWriter, r *http.Request, move bool) {
	scopes := []auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}
	event, status, call := audit.EventObjectCopy, http.StatusCreated, s.transfer.Copy
	if move {
		scopes = append(scopes, auth.ObjectsDelete)
		event, status, call = audit.EventObjectMove, http.StatusOK, s.transfer.Move
	}
	o, ok := s.prepareStore(w, r, scopes...)
	if !ok {
		return
	}
	var body copyBody
	if !decodeJSON(w, r, maxCopyBody, &body) {
		return
	}
	var keys [2]key.Key
	for i, raw := range []string{body.SourceKey, body.DestinationKey} {
		k, err := key.Parse(raw)
		if err != nil || k.IsFolderMarker() {
			writeProblem(w, r, CodeInvalidKey, "A key is not valid.")
			return
		}
		keys[i] = k
	}
	for _, k := range keys {
		if k.IsReserved() {
			s.deny(w, r, s.keyRecord(r, o, k), CodeReservedPrefix, "A key is in a reserved prefix.")
			return
		}
	}
	for _, k := range keys {
		if !o.p.AllowsKey(k) {
			s.deny(w, r, s.keyRecord(r, o, k), CodePrefixNotAllowed, "The API key may not use this key.")
			return
		}
	}
	src, dst := keys[0], keys[1]
	if src == dst {
		writeProblem(w, r, CodeInvalidRequest, "The source and the destination are the same key.")
		return
	}
	o.k = dst // from here an error record names the destination.
	if !s.requireCap(w, r, o, "ServerSideCopy", event) || !s.requireCap(w, r, o, "CopyReplaceMetadata", event) {
		return
	}

	ctx, cancel := detached(r) // the copy, and a move's delete, finish even when the client leaves.
	defer cancel()
	o.detached = true
	res, err := call(ctx, o.be, o.pol, src, dst)
	if err != nil {
		s.copyFail(w, r, o, event, err)
		return
	}
	read := s.record(r, o.p, audit.EventObjectRead, audit.OutcomeAllow, "", o.store)
	read.KeyHMAC = key.Ref{Store: o.store, Key: src}.HMAC()
	srcEff := o.pol.Effective(src, res.SourceMeta)
	read.ObjectID, read.Class, read.Visibility = res.SourceMeta.ID, srcEff.Class.String(), srcEff.Visibility.String()
	s.audit.Emit(read)
	rec := s.objRecord(r, o, event, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = res.Meta.ID, res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)

	if res.Info.ContentType == "" {
		res.Info.ContentType = res.Source.ContentType
	}
	out, err := objectInfoJSON(dst, res.Info, res.Meta.ID)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(out)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(out) //nolint:gosec // JSON from json.Marshal, served as application/json.
}

// keyRecord starts an audit record that names k, for a denial.
func (s *server) keyRecord(r *http.Request, o *objReq, k key.Key) audit.Record {
	c := *o
	c.k = k
	return s.objRecord(r, &c, "", "", "")
}

// copyFail answers an error of Copy or Move. The refusals that belong to a
// copy are audited as an error of the destination event; any other error is
// the common one. A move that could not delete its source is a 503: both
// objects exist, and no read is audited.
func (s *server) copyFail(w http.ResponseWriter, r *http.Request, o *objReq, event string, err error) {
	var (
		code   Code
		status int
		detail string
	)
	switch {
	case errors.Is(err, transfer.ErrRequiresIndex):
		code, status, detail = CodeRequiresIndex, http.StatusNotImplemented, "The object is too large to copy without an index."
	case errors.Is(err, transfer.ErrCopyConflict):
		code, status, detail = CodeCopyConflict, http.StatusConflict, "The source changed during the copy."
	case errors.Is(err, transfer.ErrMetadataTooLarge):
		code, status, detail = CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "The destination metadata would be too large."
	case errors.Is(err, transfer.ErrSourceNotDeleted):
		s.fail(w, r, o, event, fmt.Errorf("%w: %w", backend.ErrUnavailable, err))
		return
	default:
		s.fail(w, r, o, event, err)
		return
	}
	s.audit.Emit(s.objRecord(r, o, event, audit.OutcomeError, string(code)))
	writeProblemStatus(w, r, code, status, detail)
}
