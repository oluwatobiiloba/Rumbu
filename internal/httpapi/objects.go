package httpapi

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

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
	p auth.Principal
	// actor names the caller of a token route in audit records. It is unset
	// on a route with an API key, where p does.
	actor audit.Actor
	store string
	be    backend.Backend
	pol   *access.Policy
	k     key.Key
	// objectID is the object's rumbufs-id once known; records name it.
	objectID string
	// seen is the state of the object, once it was read. A refusal records it.
	seen access.Effective
	// detached is set by a handler whose backend work runs on detached(r): a
	// client that left does not end that work, so a failure of it is still
	// audited and logged.
	detached bool
}

// record starts an audit record for this request.
func (s *server) record(r *http.Request, p auth.Principal, event, outcome, reason, store string) audit.Record {
	return s.recordAs(r, audit.Actor{Type: actorAPIKey, ID: p.KeyID}, event, outcome, reason, store)
}

// recordAs is record for any actor.
func (s *server) recordAs(r *http.Request, actor audit.Actor, event, outcome, reason, store string) audit.Record {
	return audit.Record{
		Event:     event,
		Outcome:   outcome,
		Reason:    reason,
		Actor:     actor,
		Store:     store,
		RequestID: requestIDFrom(r.Context()),
		ClientIP:  s.clientIP(r),
	}
}

func (s *server) objRecord(r *http.Request, o *objReq, event, outcome, reason string) audit.Record {
	rec := s.record(r, o.p, event, outcome, reason, o.store)
	if o.actor != (audit.Actor{}) {
		rec.Actor = o.actor
	}
	if o.k != (key.Key{}) { // a request that failed before its key existed names none.
		rec.KeyHMAC = key.Ref{Store: o.store, Key: o.k}.HMAC()
	}
	rec.ObjectID = o.objectID
	return rec
}

// refusedRecord is objRecord for a refusal: it also says what state the object
// has, when it was read (ADR 0016).
func (s *server) refusedRecord(r *http.Request, o *objReq) audit.Record {
	rec := s.objRecord(r, o, "", "", "")
	if o.seen.Class != backend.ClassUnset {
		rec.Class, rec.Visibility = o.seen.Class.String(), o.seen.Visibility.String()
	}
	return rec
}

// denyRecord turns rec into the policy.deny record for c.
func (s *server) denyRecord(rec audit.Record, c Code) audit.Record {
	rec.Event, rec.Outcome, rec.Reason = audit.EventPolicyDeny, audit.OutcomeDeny, string(c)
	return rec
}

func (s *server) deny(w http.ResponseWriter, r *http.Request, rec audit.Record, c Code, detail string) {
	s.audit.Emit(s.denyRecord(rec, c))
	writeProblem(w, r, c, detail)
}

// errOtherName refuses a valid key that the store would read as another one.
var errOtherName = errors.New("the store reads the key as another name")

// keyFromPath, keyFrom and prefixFrom are the only way a name in a request
// becomes a key or a prefix (archtest.TestNamesAreChecked): each checks the
// grammar, then that the store keeps the name apart from every other.

// keyFromPath takes the key from the chi wildcard; see key.FromPath for how a
// raw path is decoded.
func (o *objReq) keyFromPath(r *http.Request) (key.Key, error) {
	k, err := key.FromPath(chi.URLParam(r, "*"), r.URL.RawPath != "")
	return k, o.checkName(k, err)
}

// keyFrom takes a key from a JSON body.
func (o *objReq) keyFrom(raw string) (key.Key, error) {
	k, err := key.Parse(raw)
	return k, o.checkName(k, err)
}

// prefixFrom takes a prefix from a query or a JSON body.
func (o *objReq) prefixFrom(raw string) (key.Prefix, error) {
	p, err := key.ParsePrefix(raw)
	return p, o.checkName(p, err)
}

func (o *objReq) checkName(n backend.Name, err error) error {
	if err == nil && !o.be.Capabilities().KeepsApart(n) {
		return errOtherName
	}
	return err
}

// badName answers a key or prefix that is not valid.
func badName(w http.ResponseWriter, r *http.Request, err error, detail string) {
	if errors.Is(err, errOtherName) {
		detail = `This store reads the name as another one. A "/" at the start, "//" and "\" can cause that.`
	}
	writeProblem(w, r, CodeInvalidKey, detail)
}

// prepareStore runs steps 1 to 3 of the check order for a route with no key:
// the principal, the scopes (all of them) and the store. A store that does
// not exist and one the key may not use answer the same 404 (C5), and neither
// is audited. objReq.k is unset.
func (s *server) prepareStore(w http.ResponseWriter, r *http.Request, scopes ...auth.Scope) (*objReq, bool) {
	p, ok := principalFrom(r.Context())
	if !ok {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return nil, false
	}
	name := chi.URLParam(r, "store")
	be, known := s.stores[name]
	usable := known && p.AllowsStore(name)
	for _, scope := range scopes {
		if p.Has(scope) {
			continue
		}
		store := ""
		if usable {
			store = name // a store name is client input until it is known and allowed; it stays out of the audit line.
		}
		s.deny(w, r, s.record(r, p, "", "", "", store), CodeScopeMissing, "The API key lacks the "+string(scope)+" scope.")
		return nil, false
	}
	if !usable {
		writeProblem(w, r, CodeNotFound, "No such store.")
		return nil, false
	}
	setStore(r, name)
	return &objReq{p: p, store: name, be: be, pol: s.policy(name)}, true
}

// prepare runs steps 2 to 6 of the check order: scope, store, key grammar,
// reserved prefix and credential prefix. It answers the failure itself.
// folderOK says whether a key that ends in "/" is acceptable.
func (s *server) prepare(w http.ResponseWriter, r *http.Request, scope auth.Scope, folderOK bool) (*objReq, bool) {
	o, ok := s.prepareStore(w, r, scope)
	if !ok {
		return nil, false
	}
	k, err := o.keyFromPath(r)
	if err != nil || (!folderOK && k.IsFolderMarker()) {
		badName(w, r, err, "The object key is not valid.")
		return nil, false
	}
	setObject(r, o.store, k)
	o.k = k
	if k.IsReserved() {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodeReservedPrefix, "The key is in a reserved prefix.")
		return nil, false
	}
	if !o.p.AllowsKey(k) {
		s.deny(w, r, s.objRecord(r, o, "", "", ""), CodePrefixNotAllowed, "The API key may not use this key.")
		return nil, false
	}
	return o, true
}

// requireCap answers 501 capability_not_supported when the store lacks the
// named capability (a field of backend.Capabilities). A non-empty event also
// gets an outcome:error audit record, as the operation was refused after the
// caller was entitled to it.
func (s *server) requireCap(w http.ResponseWriter, r *http.Request, o *objReq, flag string, event string) bool {
	if hasCap(o.be.Capabilities(), flag) {
		return true
	}
	if event != "" {
		s.audit.Emit(s.record(r, o.p, event, audit.OutcomeError, string(CodeCapabilityNotSupported), o.store))
	}
	writeProblem(w, r, CodeCapabilityNotSupported, "The store does not support this operation.")
	return false
}

func hasCap(c backend.Capabilities, flag string) bool {
	switch flag {
	case "ListContinuation":
		return c.ListContinuation
	case "ServerSideCopy":
		return c.ServerSideCopy
	case "CopyReplaceMetadata":
		return c.CopyReplaceMetadata
	case "ConditionalCopy":
		return c.ConditionalCopy
	case "Presign":
		return c.Presign
	}
	return false
}

// problemFor maps a service error to its problem code and a fixed detail.
func problemFor(err error) (Code, string) {
	var kept *transfer.KeptPrivateError
	if errors.As(err, &kept) {
		c, detail := problemFor(kept.Err)
		return c, detail + " The object was kept private."
	}
	switch {
	case errors.Is(err, access.ErrAccessWriteNeeded):
		return CodeScopeMissing, "The API key lacks the access:write scope."
	case errors.Is(err, access.ErrVisibilityAboveCeiling):
		return CodeVisibilityAboveCeiling, "The requested visibility is above what this store allows."
	case errors.Is(err, access.ErrClassCannotBeLowered):
		return CodeClassCannotBeLowered, "The object already has a higher classification."
	case errors.Is(err, access.ErrSensitiveCannotBePublic):
		return CodeSensitiveCannotBePublic, "A sensitive object cannot be public."
	case errors.Is(err, access.ErrPublicPIINeedsOpaqueKey):
		return CodePublicPiiNeedsOpaqueKey, "A public pii object needs a key that RumbuFS generated."
	case errors.Is(err, access.ErrAboveMaxBytes):
		return CodePayloadTooLarge, "The body is larger than this store's rules allow."
	case errors.Is(err, access.ErrTypeNotAllowed):
		return CodeUnsupportedMediaType, "This store's rules do not allow that content type."
	case errors.Is(err, access.ErrPresignNotAllowed):
		return CodePresignNotAllowed, "The rules or the object's class do not allow a direct transfer."
	case errors.Is(err, transfer.ErrUploadMismatch):
		return CodeUploadMismatch, "The stored object is not the one this token describes."
	case errors.Is(err, transfer.ErrPartList):
		return CodeInvalidRequest, "parts must name every part of the upload once, with the etag the store gave it."
	case errors.Is(err, transfer.ErrTypeMismatch):
		return CodeUnsupportedMediaType, "The file's content does not match its declared type."
	case errors.Is(err, transfer.ErrBudgetExhausted):
		return CodeBudgetExhausted, "The upload buffer is full. Retry shortly."
	case errors.Is(err, transfer.ErrClientTimeout):
		return CodeClientTimeout, "The request body did not arrive in time."
	case errors.Is(err, transfer.ErrTooLarge):
		return CodePayloadTooLarge, "The body is larger than a proxy upload can take."
	case errors.Is(err, transfer.ErrBodyBroken):
		return CodeInvalidRequest, "The request body is malformed or ended early."
	case errors.Is(err, transfer.ErrFormFieldAfterFile):
		return CodeFormFieldAfterFile, "A form field came after the file part."
	case errors.Is(err, transfer.ErrMultipleFiles):
		return CodeMultipleFiles, "The form has more than one file part."
	case errors.Is(err, transfer.ErrFormFieldsTooLarge):
		return CodePayloadTooLarge, "The form fields are too large."
	case errors.Is(err, transfer.ErrFormInvalid):
		return CodeInvalidRequest, "The upload form is not valid."
	case errors.Is(err, transfer.ErrWriteConflict):
		return CodeWriteConflict, "The object changed during the write. Nothing was stored."
	case errors.Is(err, backend.ErrNotFound):
		return CodeNotFound, "No such object."
	case errors.Is(err, backend.ErrPreconditionFailed):
		return CodePreconditionFailed, "A precondition failed."
	case errors.Is(err, backend.ErrRangeNotSatisfiable):
		return CodeRangeNotSatisfiable, "The range cannot be satisfied."
	case errors.Is(err, backend.ErrUnavailable), errors.Is(err, backend.ErrThrottled),
		errors.Is(err, backend.ErrNoSuchUpload): // the store dropped an upload that RumbuFS was writing.
		return CodeBackendUnavailable, "The storage backend is unavailable."
	}
	return CodeInternal, "An internal error occurred."
}

// fail answers a service error. When the client has already gone, it audits
// nothing and the access log and metrics see status 499. The exception is a
// request whose backend work ran detached (o.detached): its failure is
// audited and logged as usual, and only the answer is skipped. It writes nothing,
// except that an upload still gets a 400 problem when no header is out yet,
// because a half-closed client is still reading.
// event is the success event of the operation, for the outcome:error record.
func (s *server) fail(w http.ResponseWriter, r *http.Request, o *objReq, event string, err error) {
	// net/http cancels the request context on any failed body read, a timeout
	// or a malformed chunk included, and those two still get their answer.
	upload := event == audit.EventObjectWrite || event == audit.EventIntakeUpload
	bodyErr := errors.Is(err, transfer.ErrClientTimeout) || errors.Is(err, transfer.ErrBodyBroken)
	timedOut := routeTimedOut(r.Context())
	clientLeft := r.Context().Err() != nil && !bodyErr && !timedOut
	if errors.Is(err, transfer.ErrClientGone) || (clientLeft && !o.detached) {
		markGone(r)
		// An upload whose client half-closed is still connected, and an empty
		// 200 would tell it the object was stored. The access log keeps 499
		// and nothing is audited.
		if upload && (r.Method == http.MethodPut || r.Method == http.MethodPost) && !headerWritten(r) {
			writeProblem(w, r, CodeInvalidRequest, "The request body ended early.")
		}
		return
	}
	code, detail := problemFor(err)
	if timedOut {
		code, detail = CodeBackendUnavailable, "The request took too long."
	}
	if clientLeft {
		// Detached work failed after the client left: it is audited and
		// logged below as if the client were there, and the access log
		// records 499.
		markGone(r)
	}
	status := catalogue[code].Status
	switch {
	case isPolicyDeny(err):
		s.deny(w, r, s.refusedRecord(r, o), code, detail)
		return
	case status >= 500 && (r.Method == http.MethodHead || event == ""):
		// HEAD and the access GET (no event) are never audited (plan C8, C9).
	case status >= 500, upload && (code == CodeClientTimeout || code == CodePayloadTooLarge || code == CodeWriteConflict || code == CodeUploadMismatch):
		s.audit.Emit(s.objRecord(r, o, event, audit.OutcomeError, string(code)))
	}
	switch {
	case timedOut:
		s.routeTimeout(r)
	case status >= 500:
		s.logFailure(r, code, err)
	}
	if clientLeft {
		return // nobody is reading the problem.
	}
	if code == CodeClientTimeout {
		w.Header().Set("Connection", "close")
	}
	if errors.Is(err, backend.ErrThrottled) {
		w.Header().Set("Retry-After", "1")
	}
	writeProblem(w, r, code, detail)
}

// isPolicyDeny reports a request refused by an access rule or by the limits of
// an upload token, which is audited as policy.deny (C8).
func isPolicyDeny(err error) bool {
	for _, target := range []error{
		access.ErrAccessWriteNeeded, access.ErrVisibilityAboveCeiling, access.ErrClassCannotBeLowered,
		access.ErrSensitiveCannotBePublic, access.ErrPublicPIINeedsOpaqueKey,
		access.ErrAboveMaxBytes, access.ErrTypeNotAllowed, access.ErrPresignNotAllowed, transfer.ErrTypeMismatch,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// checkWriteRequest runs step 8a for a write of k: the config-only access
// checks, then the content limits. size is -1 when unknown. It answers the
// refusal itself.
func (s *server) checkWriteRequest(w http.ResponseWriter, r *http.Request, o *objReq, req access.WriteRequest, size int64, contentType string) bool {
	err := o.pol.CheckWriteRequest(o.k, req, o.p.Has(auth.AccessWrite))
	if err == nil {
		err = o.pol.CheckContent(o.k, size, contentType)
	}
	if err != nil {
		s.fail(w, r, o, audit.EventObjectWrite, err)
		return false
	}
	return true
}

// routeTimeout counts and logs a request that its route timeout ended. The
// route is an operationId; the line carries no key.
func (s *server) routeTimeout(r *http.Request) {
	route := "unknown"
	if i := infoFrom(r.Context()); i != nil && i.route != "" {
		route = i.route
	}
	s.m.RouteTimeouts.WithLabelValues(route).Inc()
	s.log.LogAttrs(r.Context(), slog.LevelWarn, "route timeout",
		slog.String("request_id", requestIDFrom(r.Context())), slog.String("route", route))
}

// logFailure writes one ERROR line for a 5xx answer. A backend error carries
// driver-sanitised fields; any other error logs its type only.
func (s *server) logFailure(r *http.Request, code Code, err error, more ...slog.Attr) {
	attrs := []slog.Attr{
		slog.String("request_id", requestIDFrom(r.Context())),
		slog.String("code", string(code)),
	}
	var be *backend.Error
	if errors.As(err, &be) {
		attrs = append(attrs, slog.String("op", be.Op), slog.String("kind", be.Kind.Error()), slog.String("cause", be.Cause))
	} else if errors.Is(err, transfer.ErrWorkerPanic) {
		attrs = append(attrs, slog.String("cause", "panic"))
	} else {
		attrs = append(attrs, slog.String("err_type", fmt.Sprintf("%T", err)))
	}
	s.log.LogAttrs(r.Context(), slog.LevelError, "request failed", append(attrs, more...)...)
}

// notModified answers a 304 when err is one, with the ETag the backend gave.
func notModified(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, backend.ErrNotModified) {
		return false
	}
	h := w.Header()
	var be *backend.Error
	if errors.As(err, &be) {
		if be.ETag != "" {
			h.Set("ETag", be.ETag)
		}
		if !be.LastModified.IsZero() {
			h.Set("Last-Modified", be.LastModified.UTC().Format(http.TimeFormat))
		}
	}
	h.Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusNotModified)
	return true
}

// accessHeaders reads the Rumbufs-Visibility and Rumbufs-Classification request
// headers into a WriteRequest. It answers 400 for an invalid or repeated one.
func accessHeaders(w http.ResponseWriter, r *http.Request) (access.WriteRequest, bool) {
	var req access.WriteRequest
	if v := r.Header.Values("Rumbufs-Visibility"); len(v) > 0 {
		vis, ok := backend.LookupVisibility(v[0])
		if !ok || len(v) > 1 {
			writeProblem(w, r, CodeInvalidRequest, "The Rumbufs-Visibility header is not a valid visibility.")
			return req, false
		}
		req.Visibility, req.VisibilitySet = vis, true
	}
	if v := r.Header.Values("Rumbufs-Classification"); len(v) > 0 {
		class, ok := backend.LookupClass(v[0])
		if !ok || len(v) > 1 {
			writeProblem(w, r, CodeInvalidRequest, "The Rumbufs-Classification header is not a valid classification.")
			return req, false
		}
		req.Class = class
	}
	return req, true
}

// putObject is PUT /v1/stores/{store}/objects/{key}.
func (s *server) putObject(w http.ResponseWriter, r *http.Request) {
	o, ok := s.prepare(w, r, auth.ObjectsWrite, false)
	if !ok {
		return
	}
	req, ok := accessHeaders(w, r)
	if !ok {
		return
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = defaultContentType
	}
	size := r.ContentLength // -1 when unknown
	if !s.checkWriteRequest(w, r, o, req, size, contentType) {
		return
	}
	res, err := s.transfer.Put(r.Context(), o.be, o.pol, o.k, r.Body, size, contentType, req, http.NewResponseController(w))
	if err != nil {
		o.objectID, o.seen.Class, o.seen.Visibility = res.Meta.ID, res.Class, res.Visibility
		s.fail(w, r, o, audit.EventObjectWrite, err)
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectWrite, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = res.Meta.ID, res.Class.String(), res.Visibility.String()
	s.audit.Emit(rec)
	s.forgetPublic(o.store, o.k, res.Visibility)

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
func objectHeaders(w http.ResponseWriter, pol *access.Policy, k key.Key, info backend.ObjectInfo) (access.Effective, string) {
	meta := backend.DecodeMeta(info.Metadata)
	eff := pol.Effective(k, meta)
	ct := info.ContentType
	if ct == "" {
		ct = defaultContentType
	}
	disposition, cacheControl := access.ServeHeaders(eff.Class, ct, meta.Filename)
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
	return eff, meta.ID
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
		rr.Unsatisfiable = true
	case transfer.RangeOK:
		rr.Range, rr.RangeSet = br, true
	case transfer.RangeNone:
	}
	obj, err := s.transfer.Get(r.Context(), o.be, o.k, rr)
	if err != nil {
		if notModified(w, err) {
			return
		}
		if errors.Is(err, backend.ErrRangeNotSatisfiable) {
			s.rangeNotSatisfiable(w, r, o, err)
			return
		}
		s.fail(w, r, o, audit.EventObjectRead, err)
		return
	}
	defer func() { _ = obj.Body.Close() }()

	eff, id := objectHeaders(w, o.pol, o.k, obj.Info)
	failed := s.sendObject(w, r, obj)

	// Bytes have left the proxy, so a classified read is audited even if the
	// client dropped part-way. A read of class none is audited only when the
	// backend failed mid-stream.
	if eff.Class == backend.ClassNone && !failed {
		return
	}
	rec := s.objRecord(r, o, audit.EventObjectRead, audit.OutcomeAllow, "")
	rec.ObjectID, rec.Class, rec.Visibility = id, eff.Class.String(), eff.Visibility.String()
	if failed {
		rec.Outcome, rec.Reason = audit.OutcomeError, string(CodeBackendUnavailable)
	}
	s.audit.Emit(rec)
}

// errShortObject is an object body that ended before the size the store gave.
var errShortObject = &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "the object ended early"}

// sendObject writes the status, the length headers and the body of a 200 or a
// 206; the caller has set the other headers. It reports whether the backend
// failed mid-stream. A client that left is marked gone and is not a failure.
func (s *server) sendObject(w http.ResponseWriter, r *http.Request, obj *backend.Object) (failed bool) {
	h := w.Header()
	status, length := http.StatusOK, obj.Info.Size
	if cr := obj.Range; cr != nil {
		status, length = http.StatusPartialContent, cr.End-cr.Start+1
		h.Set("Content-Range", "bytes "+strconv.FormatInt(cr.Start, 10)+"-"+strconv.FormatInt(cr.End, 10)+"/"+strconv.FormatInt(cr.Total, 10))
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))
	w.WriteHeader(status)
	// Each write gets its own deadline, so a client that stops reading is
	// cut off after WriteIdle however large the object is (C7).
	rc := http.NewResponseController(w)
	src := &trackReader{r: obj.Body}
	n, err := io.Copy(idleWriter{w: w, rc: rc, idle: s.timeouts.WriteIdle}, src)
	_ = rc.SetWriteDeadline(time.Time{})
	// A copy that failed while the backend body was still readable failed on
	// the client's side (C30).
	if err != nil && (src.err == nil || r.Context().Err() != nil) {
		markGone(r)
		return false
	}
	if err == nil && n != length {
		err = errShortObject
	}
	if err != nil {
		// The status is out, so this line is what tells the operator.
		s.logFailure(r, CodeBackendUnavailable, err)
	}
	return err != nil
}

// rangeNotSatisfiable answers 416 with Content-Range: bytes */<size>. The size
// comes from the refusal or a HEAD; a missing object is a 404 and any other
// failure is the HEAD's own.
func (s *server) rangeNotSatisfiable(w http.ResponseWriter, r *http.Request, o *objReq, refusal error) {
	var size int64
	var known *transfer.RangeError
	if errors.As(refusal, &known) {
		size = known.Size
	} else {
		var err error
		if size, err = s.transfer.Size(r.Context(), o.be, o.k); err != nil {
			s.fail(w, r, o, audit.EventObjectRead, err)
			return
		}
	}
	w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
	writeProblem(w, r, CodeRangeNotSatisfiable, "The range cannot be satisfied.")
}

// idleWriter sets a fresh write deadline before every write. A deadline that
// cannot be set (a writer without the feature) is not an error: the copy
// then runs as it did without one.
type idleWriter struct {
	w    io.Writer
	rc   *http.ResponseController
	idle time.Duration
}

func (iw idleWriter) Write(p []byte) (int, error) {
	_ = iw.rc.SetWriteDeadline(time.Now().Add(iw.idle))
	return iw.w.Write(p)
}

// trackReader remembers the first read error that is not io.EOF, to tell a
// failing backend from a failing client write.
type trackReader struct {
	r   io.Reader
	err error
}

func (t *trackReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && t.err == nil {
		t.err = err
	}
	return n, err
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
	objectHeaders(w, o.pol, o.k, info)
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
	s.auditDelete(r, o, o.k, existing)
	w.WriteHeader(http.StatusNoContent)
}
