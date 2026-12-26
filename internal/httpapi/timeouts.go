package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Timeouts are the per-route deadlines (config server.timeouts). A zero field
// takes its default. WriteIdle is how long a GET may wait on one write to a
// slow client; Object, List, Copy and BatchDelete bound the whole route.
type Timeouts struct{ List, Object, Copy, BatchDelete, WriteIdle time.Duration }

func (t Timeouts) withDefaults() Timeouts {
	def := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&t.List, 30*time.Second)
	def(&t.Object, 30*time.Second)
	def(&t.Copy, 5*time.Minute)
	def(&t.BatchDelete, 2*time.Minute)
	def(&t.WriteIdle, 60*time.Second)
	return t
}

// errRouteTimeout is the cause of a request context that a route timeout
// ended. A client cancel has another cause, so it stays a 499.
var errRouteTimeout = errors.New("route timeout")

// withTimeout bounds a route to d. route is the OpenAPI operationId: it labels
// rumbufs_route_timeouts_total, so it must never be a path.
func (s *server) withTimeout(route string, d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeoutCause(r.Context(), d, errRouteTimeout)
			defer cancel()
			if i := infoFrom(ctx); i != nil {
				i.route = route
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// routeTimedOut reports whether the route timeout of the request has passed. A
// detached context has a timer of its own for the same deadline, which can end
// the work a moment before the request context ends, so the time decides.
func routeTimedOut(ctx context.Context) bool {
	if ctx.Err() != nil {
		return errors.Is(context.Cause(ctx), errRouteTimeout)
	}
	dl, ok := ctx.Deadline()
	return ok && !time.Now().Before(dl)
}

// detached returns a context for server-side work that must finish when the
// client leaves (a flip, a copy, a move): it is not cancelled with the
// request, but it keeps the request's deadline and its timeout cause, so
// routeTimedOut still recognises a route timeout. Call it once every check
// has passed, just before the first backend call.
func detached(r *http.Request) (context.Context, context.CancelFunc) {
	ctx := context.WithoutCancel(r.Context())
	if dl, ok := r.Context().Deadline(); ok {
		return context.WithDeadlineCause(ctx, dl, errRouteTimeout)
	}
	return ctx, func() {}
}
