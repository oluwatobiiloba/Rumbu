package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const unmatched = "unmatched"

type ctxKey int

const (
	infoKey ctxKey = iota
	principalKey
)

// reqInfo is the request-scoped state that the first middleware puts in the
// context. Handlers fill in the object; the log middleware reads it after the
// handler returns. One goroutine serves a request, so no lock is needed.
type reqInfo struct {
	id    string
	ww    chimw.WrapResponseWriter
	store string
	key   key.Key
	isObj bool
	// route is the operationId a withTimeout route set, for the timeout metric.
	route string
	// gone is set when the client closed the request before an answer: nothing
	// is written, and the access log and metrics record status 499.
	gone bool
}

func infoFrom(ctx context.Context) *reqInfo {
	i, _ := ctx.Value(infoKey).(*reqInfo)
	return i
}

func requestIDFrom(ctx context.Context) string {
	if i := infoFrom(ctx); i != nil {
		return i.id
	}
	return ""
}

// RequestID is the request id the first middleware minted for ctx, or "" for
// a context that carries none. Hooks that log outside a handler use it so
// their line matches the access log.
func RequestID(ctx context.Context) string { return requestIDFrom(ctx) }

// LogAttrs are the attributes a hook line carries for ctx: the request id,
// and the store once a handler has named one. Never a key, prefix or cursor.
func LogAttrs(ctx context.Context) []slog.Attr {
	attrs := []slog.Attr{slog.String("request_id", requestIDFrom(ctx))}
	if i := infoFrom(ctx); i != nil && i.store != "" {
		attrs = append(attrs, slog.String("store", i.store))
	}
	return attrs
}

// setStore records a store the caller may use, for the log lines of requests
// that name no single key (list, copy, batch). A client-supplied name that is
// unknown or not allowed never gets here.
func setStore(r *http.Request, store string) {
	if i := infoFrom(r.Context()); i != nil {
		i.store = store
	}
}

// setObject records the store and key a handler acts on, for the access log.
// Task 10 handlers call it once the key has parsed.
func setObject(r *http.Request, store string, k key.Key) {
	if i := infoFrom(r.Context()); i != nil {
		i.store, i.key, i.isObj = store, k, true
	}
}

// requestID creates the request-scoped info, mints a UUIDv7 request id (never
// taken from the client) and wraps the response writer so later middleware
// can read the status and byte count.
func (s *server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		info := &reqInfo{id: s.newID(), ww: ww}
		next.ServeHTTP(ww, r.WithContext(context.WithValue(r.Context(), infoKey, info)))
	})
}

// recoverer turns a handler panic into 500 internal. http.ErrAbortHandler is
// passed through, as net/http expects. It logs only the type of the panic
// value: the value and the stack can carry a key or a body fragment.
func (s *server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			if rec == http.ErrAbortHandler { //nolint:errorlint // net/http compares the value itself.
				panic(rec)
			}
			s.log.ErrorContext(r.Context(), "handler panic",
				slog.String("request_id", requestIDFrom(r.Context())),
				slog.String("panic_type", fmt.Sprintf("%T", rec)))
			if info := infoFrom(r.Context()); info != nil && info.ww.Status() == 0 {
				writeProblem(w, r, CodeInternal, "An internal error occurred.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// routePattern is the chi pattern the request matched, or "unmatched".
func routePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return unmatched
}

// markGone records that the client closed the request.
func markGone(r *http.Request) {
	if i := infoFrom(r.Context()); i != nil {
		i.gone = true
	}
}

const statusClientClosed = 499

func statusOf(info *reqInfo) int {
	if info.gone {
		return statusClientClosed
	}
	if st := info.ww.Status(); st != 0 {
		return st
	}
	return http.StatusOK
}

// accessLog writes one line per request. It never logs the raw path, the
// query string or any header; a key appears only as its HMAC (key.Ref).
func (s *server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		// A deferred record still runs when the handler aborts the response.
		defer s.logRequest(r, start)
		next.ServeHTTP(w, r)
	})
}

func (s *server) logRequest(r *http.Request, start time.Time) {
	info := infoFrom(r.Context())
	if info == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("request_id", info.id),
		slog.String("method", r.Method),
		slog.String("route", routePattern(r)),
		slog.Int("status", statusOf(info)),
		slog.Int("bytes_out", info.ww.BytesWritten()),
		slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
	}
	if info.store != "" {
		attrs = append(attrs, slog.String("store", info.store))
	}
	if info.isObj {
		attrs = append(attrs, slog.Any("key", key.Ref{Store: info.store, Key: info.key}))
	}
	if ip := s.clientIP(r); ip != "" {
		attrs = append(attrs, slog.String("client_ip", ip))
	}
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "request", attrs...)
}

// metricMethod bounds the method label: a client picks its own method string.
func metricMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	default:
		return "OTHER"
	}
}

// metrics counts requests and observes their duration.
func (s *server) metrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer s.recordMetrics(r, start)
		next.ServeHTTP(w, r)
	})
}

func (s *server) recordMetrics(r *http.Request, start time.Time) {
	info := infoFrom(r.Context())
	if info == nil {
		return
	}
	route, method := routePattern(r), metricMethod(r.Method)
	s.m.HTTPRequests.WithLabelValues(route, method, strconv.Itoa(statusOf(info))).Inc()
	s.m.HTTPDuration.WithLabelValues(route, method).Observe(time.Since(start).Seconds())
}

// clientIP is the audit form of the client address, as resolved by
// Deps.ClientIP: the socket peer, or the forwarded address when the peer is
// a trusted proxy. It is "" when the peer address does not parse.
func (s *server) clientIP(r *http.Request) string {
	a := s.clientAddr.Addr(r)
	if !a.IsValid() {
		return ""
	}
	return s.audit.ClientIP(a)
}

// headerWritten reports whether the response status has been sent.
func headerWritten(r *http.Request) bool {
	i := infoFrom(r.Context())
	return i != nil && i.ww.Status() != 0
}
