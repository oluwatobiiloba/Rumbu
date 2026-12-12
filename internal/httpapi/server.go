// Package httpapi is Rumbu's HTTP layer: the router, problem responses,
// middleware, authentication, the operator routes and readiness.
package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/obs"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

// Deps are the collaborators of the HTTP layer.
type Deps struct {
	Stores    map[string]backend.Backend
	Verifier  *auth.Verifier
	Transfer  *transfer.Service
	Audit     *audit.Logger
	Log       *slog.Logger
	Metrics   *obs.Metrics
	Readiness *Readiness
	Version   string
	// NewID returns a fresh request id. Nil means a UUIDv7.
	NewID func() string
}

type server struct {
	stores    map[string]backend.Backend
	verifier  *auth.Verifier
	transfer  *transfer.Service
	audit     *audit.Logger
	log       *slog.Logger
	m         *obs.Metrics
	readiness *Readiness
	version   string
	newID     func() string
}

func newV7() string { return uuid.Must(uuid.NewV7()).String() }

func newServer(d Deps) *server {
	s := &server{
		stores: d.Stores, verifier: d.Verifier, transfer: d.Transfer, audit: d.Audit, log: d.Log,
		m: d.Metrics, readiness: d.Readiness, version: d.Version, newID: d.NewID,
	}
	if s.newID == nil {
		s.newID = newV7
	}
	return s
}

// New returns the router. Unknown routes and unserved methods answer
// 404 not_found (C9): there is no 405 code and no path ever redirects, so
// neither RedirectSlashes nor StripSlashes is installed.
func New(d Deps) http.Handler {
	s := newServer(d)
	r := chi.NewRouter()
	r.Use(s.requestID, s.accessLog, s.metrics, s.recoverer)
	notFound := func(w http.ResponseWriter, req *http.Request) {
		writeProblem(w, req, CodeNotFound, "No such route.")
	}
	r.NotFound(notFound)
	r.MethodNotAllowed(notFound)

	r.Get("/health", s.health)
	r.Get("/ready", s.ready)
	r.Get("/version", s.versionInfo)
	r.Method(http.MethodGet, "/metrics", s.metricsHandler())

	r.Group(func(r chi.Router) {
		r.Use(s.authn)
		const objects = "/v1/stores/{store}/objects/*"
		r.Put(objects, s.objectStub)
		r.Get(objects, s.objectStub)
		r.Head(objects, s.objectStub)
		r.Delete(objects, s.objectStub)
	})
	return r
}

// objectStub stands in for the Task 10 object handlers: an authenticated
// request reaches it, and it answers 404 without touching a backend.
func (s *server) objectStub(w http.ResponseWriter, r *http.Request) {
	if _, ok := principalFrom(r.Context()); !ok {
		writeProblem(w, r, CodeInternal, "An internal error occurred.")
		return
	}
	writeProblem(w, r, CodeNotFound, "Object handlers are not wired yet.")
}
