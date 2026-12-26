// Package publicroute serves /p/{store}/{key} to anonymous visitors. It is the
// one route that answers without credentials, so it serves an object only
// when that object is effectively public now (C1), and it answers every other
// case, a private object and a missing one alike, with the same fixed 404
// (ADR 0017 section 4). Its only error bodies are the three fixed ones.
package publicroute

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/clientip"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/obs"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

// Settings is the part of config.Public the handler needs.
type Settings struct {
	RateLimit       ratelimit.Config
	NegativeTTL     time.Duration
	NegativeEntries int
}

// Deps is everything the handler uses. A store without a Policies entry uses
// access.DefaultPolicy().
type Deps struct {
	Stores    map[string]backend.Backend
	Policies  map[string]*access.Policy
	Settings  Settings
	ClientIP  clientip.Resolver
	Audit     *audit.Logger
	Log       *slog.Logger
	Metrics   *obs.Metrics
	WriteIdle time.Duration
	// LinkTTL is the lifetime of a link to the store for an object of class
	// none, under the shortest signed_url_max_ttl of the matching rules (0 when
	// none is set). An error means that no link is allowed. Nil turns redirects
	// off.
	LinkTTL   func(ruleMax time.Duration) (time.Duration, error)
	RequestID func(context.Context) string
	Now       func() time.Time
	// OnClientGone is called when the client left before the answer was
	// complete, so the access log and metrics can record 499 (R73, R113).
	// Nil is allowed.
	OnClientGone func(*http.Request)
}

// Handler is the public route.
type Handler struct {
	d       Deps
	limiter *ratelimit.Limiter
	neg     *negCache
}

// New builds the handler, its rate limiter and its negative cache.
func New(d Deps) *Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	var onHit func()
	if d.Metrics != nil {
		onHit = d.Metrics.PublicNegativeHits.Inc
	}
	return &Handler{
		d:       d,
		limiter: ratelimit.New(d.Settings.RateLimit, d.Now),
		neg:     newNegCache(d.Settings.NegativeTTL, d.Settings.NegativeEntries, d.Now, onHit),
	}
}

// Forget drops the negative-cache entry for k, so this replica serves an
// object a write or flip just made public without waiting for the TTL (C14).
func (h *Handler) Forget(store string, k key.Key) {
	h.neg.forget(key.Ref{Store: store, Key: k}.HMAC())
}

// trackWriter remembers whether the response has started.
type trackWriter struct {
	http.ResponseWriter
	started bool
}

func (t *trackWriter) WriteHeader(code int) {
	t.started = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackWriter) Write(p []byte) (int, error) {
	t.started = true
	return t.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the real writer.
func (t *trackWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// ServeHTTP handles one request whose path is /p/{store}/{escaped key}. The
// order is fixed (C12): rate limit, method, store and key, negative cache,
// backend, effective visibility, preconditions, redirect, range, serve. Nothing reaches
// the backend before the fifth step.
func (h *Handler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w := &trackWriter{ResponseWriter: rw}
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		if p == http.ErrAbortHandler { //nolint:errorlint // net/http compares by identity.
			panic(http.ErrAbortHandler)
		}
		// The panic value is not logged: it could hold anything.
		h.d.Log.LogAttrs(r.Context(), slog.LevelError, "public route panic",
			slog.String("request_id", h.requestID(r)), slog.String("panic_type", fmt.Sprintf("%T", p)))
		if w.started {
			panic(http.ErrAbortHandler)
		}
		unavailable(w)
	}()

	if !h.limiter.Allow(h.d.ClientIP.Addr(r)) {
		rateLimited(w)
		return
	}
	if r.Method != http.MethodGet {
		notFound(w)
		return
	}
	storeName, k, ok := parsePath(r.URL.EscapedPath())
	if !ok {
		notFound(w)
		return
	}
	be, ok := h.d.Stores[storeName]
	if !ok {
		notFound(w)
		return
	}
	pol := h.d.Policies[storeName]
	if pol == nil {
		pol = access.DefaultPolicy()
	}
	ref := key.Ref{Store: storeName, Key: k}.HMAC()
	if h.neg.hit(ref) {
		notFound(w)
		return
	}
	req := &request{h: h, w: w, r: r, be: be, pol: pol, store: storeName, k: k, ref: ref}
	if h.d.LinkTTL != nil && pol.MayRedirect(k) && be.Capabilities().Presign && req.serveRedirect() {
		return
	}
	if _, ranged := r.Header["Range"]; ranged {
		req.serveRanged()
		return
	}
	if _, ifRange := r.Header["If-Range"]; ifRange {
		req.serveRanged()
		return
	}
	req.servePlain()
}

// parsePath splits "/p/{store}/{key}" and checks the key. Any malformed path
// is false, which the caller answers with the fixed 404.
func parsePath(escaped string) (string, key.Key, bool) {
	rest, ok := strings.CutPrefix(escaped, "/p/")
	if !ok {
		return "", key.Key{}, false
	}
	store, esc, ok := strings.Cut(rest, "/")
	if !ok || store == "" || esc == "" {
		return "", key.Key{}, false
	}
	k, err := key.FromPath(esc, true)
	if err != nil || k.IsFolderMarker() || k.IsReserved() {
		return "", key.Key{}, false
	}
	return store, k, true
}

// clientGone tells the owner of the access log that the client left.
func (h *Handler) clientGone(r *http.Request) {
	if h.d.OnClientGone != nil {
		h.d.OnClientGone(r)
	}
}

func (h *Handler) requestID(r *http.Request) string {
	if h.d.RequestID == nil {
		return ""
	}
	return h.d.RequestID(r.Context())
}

type request struct {
	h     *Handler
	w     *trackWriter
	r     *http.Request
	be    backend.Backend
	pol   *access.Policy
	store string
	k     key.Key
	ref   string
}

// fail answers a backend failure: a missing object is the cached 404, anything
// else the fixed 503, logged without the key and never cached.
func (q *request) fail(err error) {
	if errors.Is(err, backend.ErrNotFound) {
		q.h.neg.add(q.ref)
		notFound(q.w)
		return
	}
	if q.r.Context().Err() != nil {
		q.h.clientGone(q.r) // the client left: write nothing, log nothing.
		return
	}
	q.logFailure(err)
	unavailable(q.w)
}

// logFailure writes one ERROR line for a backend failure. It carries the
// driver-sanitised fields of a backend error, or the type of any other error.
// Never the key.
func (q *request) logFailure(err error) {
	attrs := []slog.Attr{slog.String("request_id", q.h.requestID(q.r)), slog.String("code", "backend_unavailable")}
	var be *backend.Error
	if errors.As(err, &be) {
		attrs = append(attrs, slog.String("op", be.Op), slog.String("kind", be.Kind.Error()), slog.String("cause", be.Cause))
	} else if err != nil {
		attrs = append(attrs, slog.String("err_type", fmt.Sprintf("%T", err)))
	}
	q.h.d.Log.LogAttrs(q.r.Context(), slog.LevelError, "request failed", attrs...)
}

// visible computes the effective access state. When the object is not
// effectively public it caches that and answers the fixed 404.
func (q *request) visible(info backend.ObjectInfo) (backend.Meta, access.Effective, bool) {
	meta := backend.DecodeMeta(info.Metadata)
	eff := q.pol.Effective(q.k, meta)
	if eff.Visibility != backend.Public {
		q.h.neg.add(q.ref)
		notFound(q.w)
		return meta, eff, false
	}
	return meta, eff, true
}

// preconditions answers 412 or 304 and reports whether the request is done.
func (q *request) preconditions(info backend.ObjectInfo, meta backend.Meta, eff access.Effective) bool {
	switch transfer.EvalPreconditions(q.r.Header, info.ETag, info.LastModified, q.h.d.Now()) {
	case transfer.PreconditionFailed:
		writeEmpty(q.w, http.StatusPreconditionFailed, 0)
		return true
	case transfer.PreconditionNotModified:
		q.successHeaders(info, q.serveHeaders(info, meta, eff))
		q.w.WriteHeader(http.StatusNotModified)
		return true
	case transfer.PreconditionPass:
	}
	return false
}

func (q *request) serveHeaders(info backend.ObjectInfo, meta backend.Meta, eff access.Effective) access.PublicServe {
	return q.pol.PublicHeaders(q.k, eff, contentType(info), meta.Filename)
}

func contentType(info backend.ObjectInfo) string {
	if info.ContentType == "" {
		return "application/octet-stream"
	}
	return info.ContentType
}

// successHeaders sets the headers every 200, 206 and 304 carries.
func (q *request) successHeaders(info backend.ObjectInfo, ps access.PublicServe) {
	hd := q.w.Header()
	hd.Set("ETag", info.ETag)
	if !info.LastModified.IsZero() {
		hd.Set("Last-Modified", info.LastModified.UTC().Format(http.TimeFormat))
	}
	hd.Set("Cache-Control", ps.CacheControl)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", "sandbox")
	if ps.Hardened {
		hd.Set("X-Robots-Tag", "noindex, nofollow")
		hd.Set("Referrer-Policy", "no-referrer")
	}
}

// servePlain is a GET without Range or If-Range: one backend GET.
func (q *request) servePlain() {
	obj, err := q.be.Get(q.r.Context(), q.k, backend.GetOptions{})
	if err != nil {
		q.fail(err)
		return
	}
	defer func() { _ = obj.Body.Close() }()
	meta, eff, ok := q.visible(obj.Info)
	if !ok || q.preconditions(obj.Info, meta, eff) {
		return
	}
	q.stream(obj, meta, eff, http.StatusOK, obj.Info.Size)
}

// serveRedirect is a GET of a name whose rules allow a redirect (ADR 0018
// section 2). A HEAD comes first whatever is stored, so a private and a missing
// object cost the same. It reports whether the request is answered; if not, the
// object is public but must be streamed. A Range is left to the store.
func (q *request) serveRedirect() bool {
	info, err := q.be.Head(q.r.Context(), q.k, backend.Conditions{})
	if err != nil {
		q.fail(err)
		return true
	}
	meta, eff, ok := q.visible(info)
	if !ok || q.preconditions(info, meta, eff) {
		return true
	}
	if !q.pol.AllowRedirect(q.k, eff) {
		return false
	}
	// The store sends an object's metadata along with it. What another program
	// wrote there is not for visitors, and a signature cannot hide it (R245).
	if len(backend.Foreign(info.Metadata)) > 0 {
		return false
	}
	ttl, err := q.h.d.LinkTTL(q.pol.Evaluate(q.k).SignedURLMaxTTL.Value)
	if err != nil {
		return false
	}
	ps := q.serveHeaders(info, meta, eff)
	link, err := q.be.PresignGet(q.r.Context(), q.k, backend.PresignGetOptions{
		ContentType: contentType(info), ContentDisposition: ps.Disposition, CacheControl: ps.CacheControl,
	}, ttl)
	if err != nil {
		q.fail(err)
		return true
	}
	redirect(q.w, link.URL)
	if q.h.d.Metrics != nil {
		q.h.d.Metrics.PublicRedirects.Inc()
	}
	return true
}

// serveRanged is a GET with a Range or If-Range header: a HEAD decides
// visibility, preconditions and range locally, then a GET fetches the bytes
// and is checked again.
func (q *request) serveRanged() {
	info, err := q.be.Head(q.r.Context(), q.k, backend.Conditions{})
	if err != nil {
		q.fail(err)
		return
	}
	meta, eff, ok := q.visible(info)
	if !ok || q.preconditions(info, meta, eff) {
		return
	}
	opts := backend.GetOptions{}
	start, end, res := transfer.ResolveRange(q.r.Header, info)
	ranged := res == transfer.RangeOK
	switch res {
	case transfer.RangeUnsatisfiable:
		writeEmpty(q.w, http.StatusRequestedRangeNotSatisfiable, info.Size)
		return
	case transfer.RangeOK:
		opts.Range = transfer.ByteRange{Start: start, End: end}.Header()
	case transfer.RangeNone:
	}
	obj, err := q.be.Get(q.r.Context(), q.k, opts)
	if err != nil {
		q.fail(err)
		return
	}
	defer func() { _ = obj.Body.Close() }()
	// The object may have changed since the HEAD: judge it again.
	meta, eff, ok = q.visible(obj.Info)
	if !ok {
		return
	}
	if obj.Info.ETag != info.ETag {
		unavailable(q.w)
		return
	}
	if !ranged {
		q.stream(obj, meta, eff, http.StatusOK, obj.Info.Size)
		return
	}
	cr := obj.Range
	if cr == nil || cr.Start != start || cr.End != end || cr.Total != info.Size {
		unavailable(q.w) // the store did not honour the range we asked for.
		return
	}
	q.stream(obj, meta, eff, http.StatusPartialContent, end-start+1)
}

// stream writes the headers and the body of a 200 or 206 and audits it when
// the class is internal or pii. A failure after the headers aborts the
// connection (C12).
func (q *request) stream(obj *backend.Object, meta backend.Meta, eff access.Effective, status int, length int64) {
	info := obj.Info
	ps := q.serveHeaders(info, meta, eff)
	q.successHeaders(info, ps)
	hd := q.w.Header()
	hd.Set("Content-Type", contentType(info))
	hd.Set("Content-Length", strconv.FormatInt(length, 10))
	hd.Set("Content-Disposition", ps.Disposition)
	hd.Set("Accept-Ranges", "bytes")
	if status == http.StatusPartialContent {
		hd.Set("Content-Range", "bytes "+strconv.FormatInt(obj.Range.Start, 10)+"-"+strconv.FormatInt(obj.Range.End, 10)+"/"+strconv.FormatInt(obj.Range.Total, 10))
	}
	q.w.WriteHeader(status)
	q.auditRead(meta, eff)

	rc := http.NewResponseController(q.w)
	iw := &idleWriter{w: q.w, rc: rc, idle: q.h.d.WriteIdle}
	br := &trackReader{r: obj.Body}
	n, err := io.Copy(iw, br)
	_ = rc.SetWriteDeadline(time.Time{})
	if err != nil || n != length {
		switch {
		case iw.err != nil || q.r.Context().Err() != nil:
			q.h.clientGone(q.r) // the client stopped reading or left.
		default:
			q.logFailure(br.err) // the backend read failed or ended short.
		}
		panic(http.ErrAbortHandler)
	}
}

// trackReader keeps the last read error, so a failed backend read can be told
// from a failed write to the client.
type trackReader struct {
	r   io.Reader
	err error
}

func (t *trackReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		t.err = err
	}
	return n, err
}

// auditRead writes object.read for a public read of class internal or pii
// (C13). The key and the client address appear only as keyed hashes.
func (q *request) auditRead(meta backend.Meta, eff access.Effective) {
	if q.h.d.Audit == nil || (eff.Class != backend.ClassInternal && eff.Class != backend.ClassPII) {
		return
	}
	q.h.d.Audit.Emit(audit.Record{
		Event:      audit.EventObjectRead,
		Outcome:    audit.OutcomeAllow,
		Actor:      audit.Actor{Type: "public"},
		Store:      q.store,
		ObjectID:   meta.ID,
		KeyHMAC:    q.ref,
		Class:      eff.Class.String(),
		Visibility: eff.Visibility.String(),
		RequestID:  q.h.requestID(q.r),
		ClientIP:   q.clientIPHash(),
	})
}

// clientIPHash is the audit form of the client address, or "" when the peer
// address does not parse.
func (q *request) clientIPHash() string {
	a := q.h.d.ClientIP.Addr(q.r)
	if !a.IsValid() {
		return ""
	}
	return q.h.d.Audit.ClientIP(a)
}

// idleWriter sets a fresh write deadline before every write, so a client that
// stops reading is cut off after idle however large the object is. A writer
// that cannot take a deadline is not an error.
type idleWriter struct {
	w    io.Writer
	rc   *http.ResponseController
	idle time.Duration
	// err is the last write error.
	err error
}

func (iw *idleWriter) Write(p []byte) (int, error) {
	if iw.idle > 0 {
		_ = iw.rc.SetWriteDeadline(time.Now().Add(iw.idle))
	}
	n, err := iw.w.Write(p)
	if err != nil {
		iw.err = err
	}
	return n, err
}
