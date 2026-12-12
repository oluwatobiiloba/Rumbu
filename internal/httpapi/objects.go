package httpapi

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

const defaultContentType = "application/octet-stream"

// objReq is a request that passed steps 1 to 6 of the check order.
type objReq struct {
	p     auth.Principal
	store string
	be    backend.Backend
	k     key.Key
}

// record starts an audit record for this request.
func (s *server) record(r *http.Request, p auth.Principal, event, outcome, reason, store string) audit.Record {
	return audit.Record{
		Event:     event,
		Outcome:   outcome,
		Reason:    reason,
		Actor:     audit.Actor{Type: actorAPIKey, ID: p.KeyID},
		Store:     store,
		RequestID: requestIDFrom(r.Context()),
		ClientIP:  s.clientIP(r),
	}
}

func (s *server) objRecord(r *http.Request, o *objReq, event, outcome, reason string) audit.Record {
	rec := s.record(r, o.p, event, outcome, reason, o.store)
	rec.KeyHMAC = key.Ref{Store: o.store, Key: o.k}.HMAC()
	return rec
}

func (s *server) deny(w http.ResponseWriter, r *http.Request, rec audit.Record, c Code, detail string) {
	rec.Event, rec.Outcome, rec.Reason = audit.EventPolicyDeny, audit.OutcomeDeny, string(c)
	s.audit.Emit(rec)
	writeProblem(w, r, c, detail)
}

// objectKey takes the key from the chi wildcard. chi routes on RawPath when
// it is set, so the wildcard is then still encoded: it is decoded exactly
// once. Without a RawPath, URL.Path was decoded once by net/http already and
// is used as it is, so %252F stays the literal text %2F.
func objectKey(r *http.Request) (key.Key, error) {
	raw := chi.URLParam(r, "*")
	if r.URL.RawPath != "" {
		dec, err := url.PathUnescape(raw)
		if err != nil {
			return key.Key{}, key.ErrInvalid
		}
		raw = dec
	}
	return key.Parse(raw)
}

// prepare runs steps 2 to 6 of the check order: scope, store, key grammar,
// reserved prefix and credential prefix. It answers the failure itself.
// folderOK says whether a key that ends in "/" is acceptable.
func (s *server) prepare(w http.ResponseWriter, r *http.Request, scope auth.Scope, folderOK bool) (*objReq, bool) {
	p, ok := principalFrom(r.Context())
	if !ok {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return nil, false
	}
	name := chi.URLParam(r, "store")
	be, known := s.stores[name]
	if !p.Has(scope) {
		store := ""
		if known {
			store = name // an unknown store name is client input; it stays out of the audit line.
		}
		s.deny(w, r, s.record(r, p, "", "", "", store), CodeScopeMissing, "The API key lacks the "+string(scope)+" scope.")
		return nil, false
	}
	if !known {
		writeProblem(w, r, CodeNotFound, "No such store.")
		return nil, false
	}
	k, err := objectKey(r)
	if err != nil || (!folderOK && k.IsFolderMarker()) {
		writeProblem(w, r, CodeInvalidKey, "The object key is not valid.")
		return nil, false
	}
	setObject(r, name, k)
	o := &objReq{p: p, store: name, be: be, k: k}
	if k.IsReserved() {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodeReservedPrefix, "The key is in a reserved prefix.")
		return nil, false
	}
	if !p.AllowsKey(k) {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodePrefixNotAllowed, "The API key may not use this key.")
		return nil, false
	}
	return o, true
}

// problemFor maps a service error to its problem code and a fixed detail.
func problemFor(err error) (Code, string) {
	switch {
	case errors.Is(err, access.ErrVisibilityAboveCeiling):
		return CodeVisibilityAboveCeiling, "The requested visibility is above what this store allows."
	case errors.Is(err, access.ErrClassCannotBeLowered):
		return CodeClassCannotBeLowered, "The object already has a higher classification."
	case errors.Is(err, transfer.ErrBudgetExhausted):
		return CodeBudgetExhausted, "The upload buffer is full. Retry shortly."
	case errors.Is(err, transfer.ErrClientTimeout):
		return CodeClientTimeout, "The request body did not arrive in time."
	case errors.Is(err, transfer.ErrTooLarge):
		return CodePayloadTooLarge, "The body is larger than a proxy upload can take."
	case errors.Is(err, transfer.ErrBodyBroken):
		return CodeInvalidRequest, "The request body is malformed or ended early."
	case errors.Is(err, backend.ErrNotFound):
		return CodeNotFound, "No such object."
	case errors.Is(err, backend.ErrPreconditionFailed):
		return CodePreconditionFailed, "A precondition failed."
	case errors.Is(err, backend.ErrRangeNotSatisfiable):
		return CodeRangeNotSatisfiable, "The range cannot be satisfied."
	case errors.Is(err, backend.ErrUnavailable):
		return CodeBackendUnavailable, "The storage backend is unavailable."
	}
	return CodeInternal, "An internal error occurred."
}

// fail answers a service error. When the client has already gone, it writes
// nothing and audits nothing; the access log and metrics see status 499.
// event is the success event of the operation, for the outcome:error record.
func (s *server) fail(w http.ResponseWriter, r *http.Request, o *objReq, event string, err error) {
	// net/http cancels the request context on any failed body read, a timeout
	// or a malformed chunk included, and those two still get their answer.
	bodyErr := errors.Is(err, transfer.ErrClientTimeout) || errors.Is(err, transfer.ErrBodyBroken)
	if r.Context().Err() != nil && !bodyErr {
		markGone(r)
		return
	}
	code, detail := problemFor(err)
	status := catalogue[code].Status
	switch {
	case code == CodeVisibilityAboveCeiling || code == CodeClassCannotBeLowered:
		s.deny(w, r, s.objRecord(r, o, "", "", ""), code, detail)
		return
	case status >= 500 && r.Method == http.MethodHead:
		// HEAD is never audited (plan C8).
	case status >= 500, event == audit.EventObjectWrite && (code == CodeClientTimeout || code == CodePayloadTooLarge):
		s.audit.Emit(s.objRecord(r, o, event, audit.OutcomeError, string(code)))
	}
	if status >= 500 {
		s.logFailure(r, code, err)
	}
	if code == CodeClientTimeout {
		w.Header().Set("Connection", "close")
	}
	writeProblem(w, r, code, detail)
}

// logFailure writes one ERROR line for a 5xx answer. A backend error carries
// driver-sanitised fields; any other error logs its type only.
func (s *server) logFailure(r *http.Request, code Code, err error) {
	attrs := []slog.Attr{
		slog.String("request_id", requestIDFrom(r.Context())),
		slog.String("code", string(code)),
	}
	var be *backend.Error
	if errors.As(err, &be) {
		attrs = append(attrs, slog.String("op", be.Op), slog.String("kind", be.Kind.Error()), slog.String("cause", be.Cause))
	} else {
		attrs = append(attrs, slog.String("err_type", fmt.Sprintf("%T", err)))
	}
	s.log.LogAttrs(r.Context(), slog.LevelError, "request failed", attrs...)
}

// notModified answers a 304 when err is one, with the ETag the backend gave.
func notModified(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, backend.ErrNotModified) {
		return false
	}
	h := w.Header()
	var be *backend.Error
	if errors.As(err, &be) && be.ETag != "" {
		h.Set("ETag", be.ETag)
	}
	h.Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusNotModified)
	return true
}

// putObject is PUT /v1/stores/{store}/objects/{key}.
func (s *server) putObject(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsWrite, false)
	if !ok {
		return
	}
	var req access.WriteRequest
	if v := r.Header.Values("Rumbu-Visibility"); len(v) > 0 {
		vis, ok := backend.LookupVisibility(v[0])
		if !ok || len(v) > 1 {
			writeProblem(w, r, CodeInvalidRequest, "The Rumbu-Visibility header is not a valid visibility.")
			return
		}
		req.Visibility, req.VisibilitySet = vis, true
	}
	if v := r.Header.Values("Rumbu-Classification"); len(v) > 0 {
		class, ok := backend.LookupClass(v[0])
		if !ok || len(v) > 1 {
			writeProblem(w, r, CodeInvalidRequest, "The Rumbu-Classification header is not a valid classification.")
			return
		}
		req.Class = class
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = defaultContentType
	}
	size := r.ContentLength // -1 when unknown
	res, err := s.transfer.Put(r.Context(), o.be, o.k, r.Body, size, contentType, req, http.NewResponseController(w))
	if err != nil {
		s.fail(w, r, o, audit.EventObjectWrite, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectWrite, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = res.Meta.ID, res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)

	if res.Info.ContentType == "" {
		res.Info.ContentType = contentType
	}
	body, err := objectInfoJSON(o.k, res.Info, res.Meta.ID)
	if err != nil {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body) //nolint:gosec // JSON from json.Marshal, served as application/json.
}

// objectHeaders sets the headers that GET and HEAD share (C6) and returns
// the effective class and the object id.
func objectHeaders(w http.ResponseWriter, info backend.ObjectInfo) (backend.Class, string) {
	meta := backend.DecodeMeta(info.Metadata)
	_, class, _ := access.Resolve(meta)
	ct := info.ContentType
	if ct == "" {
		ct = defaultContentType
	}
	disposition, cacheControl := access.ServeHeaders(class, ct)
	h := w.Header()
	h.Set("ETag", info.ETag)
	if !info.LastModified.IsZero() {
		h.Set("Last-Modified", info.LastModified.UTC().Format(http.TimeFormat))
	}
	h.Set("Accept-Ranges", "bytes")
	h.Set("Content-Type", ct)
	h.Set("Content-Disposition", disposition)
	h.Set("Cache-Control", cacheControl)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox")
	return class, meta.ID
}

// getObject is GET /v1/stores/{store}/objects/{key}.
func (s *server) getObject(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsRead, false)
	if !ok {
		return
	}
	rr := transfer.ReadRequest{Conditions: transfer.ReadConditions(r.Header), IfRange: r.Header.Get("If-Range")}
	br, res := transfer.ParseRange(r.Header.Get("Range"))
	switch res {
	case transfer.RangeUnsatisfiable:
		writeProblem(w, r, CodeRangeNotSatisfiable, "The range cannot be satisfied.")
		return
	case transfer.RangeOK:
		rr.Range, rr.RangeSet = br, true
	case transfer.RangeNone:
	}
	obj, err := s.transfer.Get(r.Context(), o.be, o.k, rr)
	if err != nil {
		if notModified(w, err) {
			return
		}
		s.fail(w, r, o, audit.EventObjectRead, err)
		return
	}
	defer func() { _ = obj.Body.Close() }()

	class, id := objectHeaders(w, obj.Info)
	h := w.Header()
	status, length := http.StatusOK, obj.Info.Size
	if cr := obj.Range; cr != nil {
		status, length = http.StatusPartialContent, cr.End-cr.Start+1
		h.Set("Content-Range", "bytes "+strconv.FormatInt(cr.Start, 10)+"-"+strconv.FormatInt(cr.End, 10)+"/"+strconv.FormatInt(cr.Total, 10))
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))
	w.WriteHeader(status)
	_, copyErr := io.Copy(w, obj.Body)

	// Bytes have left the proxy, so a classified read is audited even if the
	// client dropped part-way. A read of class none is audited only when the
	// backend failed mid-stream.
	gone := copyErr != nil && r.Context().Err() != nil
	if gone {
		markGone(r)
	}
	failed := copyErr != nil && !gone
	if class == backend.ClassNone && !failed {
		return
	}
	vis, _, _ := access.Resolve(backend.DecodeMeta(obj.Info.Metadata))
	rec := s.objRecord(r, o, audit.EventObjectRead, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = id, class.String(), vis.String()
	if failed {
		rec.Outcome, rec.Reason = audit.OutcomeError, string(CodeBackendUnavailable)
	}
	s.audit.Emit(rec)
}

// headObject is HEAD /v1/stores/{store}/objects/{key}. It is not audited.
func (s *server) headObject(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsRead, true)
	if !ok {
		return
	}
	info, err := s.transfer.Head(r.Context(), o.be, o.k, transfer.ReadConditions(r.Header))
	if err != nil {
		if notModified(w, err) {
			return
		}
		s.fail(w, r, o, audit.EventObjectRead, err)
		return
	}
	objectHeaders(w, info)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
	w.WriteHeader(http.StatusOK)
}

// deleteObject is DELETE /v1/stores/{store}/objects/{key}. A missing object is
// a 204 as well.
func (s *server) deleteObject(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsDelete, true)
	if !ok {
		return
	}
	existing, err := s.transfer.Delete(r.Context(), o.be, o.k)
	if err != nil {
		s.fail(w, r, o, audit.EventObjectDelete, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectDelete, audit.OutcomeAllow, "")
	if existing != nil {
		meta := backend.DecodeMeta(existing.Metadata)
		vis, class, _ := access.Resolve(meta)
		rec.ObjectID, rec.Class, rec.Visibility = meta.ID, class.String(), vis.String()
	}
	s.audit.Emit(rec)
	w.WriteHeader(http.StatusNoContent)
}
