// Package httpapi is RumbuFS's HTTP layer: the router, problem responses,
// middleware, authentication, the operator routes and readiness.
package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/clientip"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/listing"
	"github.com/oluwatobiiloba/rumbu/internal/obs"
	"github.com/oluwatobiiloba/rumbu/internal/publicroute"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbu/internal/transfer"
)

// Deps are the collaborators of the HTTP layer.
type Deps struct {
	Stores map[string]backend.Backend
	// Policies are the stores' access policies. A store without an entry
	// has access.DefaultPolicy().
	Policies map[string]*access.Policy
	// ReusableUploads names the stores without conditional_put that may still
	// give out presigned PUTs.
	ReusableUploads map[string]bool
	Verifier        *auth.Verifier
	Transfer        *transfer.Service
	Audit           *audit.Logger
	Log             *slog.Logger
	Metrics         *obs.Metrics
	Readiness       *Readiness
	Version         string
	// Timeouts are the route deadlines; a zero field takes its default.
	Timeouts Timeouts
	// Listing serves the list route.
	Listing *listing.Service
	// NewID returns a fresh request id. Nil means a UUIDv7.
	NewID func() string
	// ClientIP resolves the client address. The zero value uses the socket
	// address only and never reads a forwarding header.
	ClientIP clientip.Resolver
	// Public holds the public route's rate limit and negative cache.
	Public publicroute.Settings
	// Tokens holds the signed-token ring, lifetimes, rate limit and CORS.
	Tokens TokenSettings
}

// publicLinkTTL is the longest lifetime of a link that the public route gives
// out (R240).
const publicLinkTTL = 5 * time.Minute

type server struct {
	stores          map[string]backend.Backend
	policies        map[string]*access.Policy
	reusableUploads map[string]bool
	verifier        *auth.Verifier
	transfer        *transfer.Service
	audit           *audit.Logger
	log             *slog.Logger
	m               *obs.Metrics
	readiness       *Readiness
	version         string
	newID           func() string
	timeouts        Timeouts
	listing         *listing.Service
	clientAddr      clientip.Resolver
	public          *publicroute.Handler
	tokens          TokenSettings
	// tokenLimiter limits the token routes per client address, and
	// uploadLimiter the upload routes per token ID.
	tokenLimiter  *ratelimit.Limiter
	uploadLimiter *ratelimit.IDLimiter
}

// forgetPublic drops the public route's negative-cache entry for an object a
// write or flip on this replica just left public (C14).
func (s *server) forgetPublic(store string, k key.Key, v backend.Visibility) {
	if v == backend.Public {
		s.public.Forget(store, k)
	}
}

// policy returns the access policy of a store.
func (s *server) policy(store string) *access.Policy {
	if p := s.policies[store]; p != nil {
		return p
	}
	return access.DefaultPolicy()
}

func newV7() string { return uuid.Must(uuid.NewV7()).String() }

func newServer(d Deps) *server {
	s := &server{
		stores: d.Stores, policies: d.Policies, reusableUploads: d.ReusableUploads, verifier: d.Verifier, transfer: d.Transfer, audit: d.Audit, log: d.Log,
		m: d.Metrics, readiness: d.Readiness, version: d.Version, newID: d.NewID,
		timeouts: d.Timeouts.withDefaults(), listing: d.Listing, clientAddr: d.ClientIP,
		tokens: d.Tokens, tokenLimiter: ratelimit.New(d.Tokens.RateLimit, time.Now),
		uploadLimiter: ratelimit.NewID(d.Tokens.UploadRateLimit, time.Now),
	}
	if s.newID == nil {
		s.newID = newV7
	}
	s.public = publicroute.New(publicroute.Deps{
		Stores: d.Stores, Policies: d.Policies, Settings: d.Public, ClientIP: d.ClientIP,
		Audit: d.Audit, Log: d.Log, Metrics: d.Metrics, WriteIdle: s.timeouts.WriteIdle,
		RequestID: requestIDFrom, OnClientGone: markGone,
		LinkTTL: func(ruleMax time.Duration) (time.Duration, error) {
			return s.tokens.Caps.Grant(backend.ClassNone, 0, publicLinkTTL, ruleMax)
		},
	})
	return s
}

// New returns the router. Unknown routes and unserved methods answer
// 404 not_found (C9): there is no 405 code and the router never redirects, so
// neither RedirectSlashes nor StripSlashes is installed.
func New(d Deps) http.Handler {
	s := newServer(d)
	r := chi.NewRouter()
	r.Use(s.requestID, s.accessLog, s.metrics, boundBody, s.recoverer)
	notFound := func(w http.ResponseWriter, req *http.Request) {
		writeProblem(w, req, CodeNotFound, "No such route.")
	}
	r.NotFound(notFound)
	r.MethodNotAllowed(notFound)

	r.Get("/health", s.health)
	r.Get("/ready", s.ready)
	r.Get("/version", s.versionInfo)
	r.Method(http.MethodGet, "/metrics", s.metricsHandler())

	// The public route is anonymous and streams like getObject: no route
	// timeout, WriteIdle bounds each write. It parses the whole path itself,
	// so it is mounted without stripping the prefix (C7, C12).
	r.Handle("/p/*", s.public)

	// The token routes have no API key: the token in the path is the
	// credential. A preflight does no work, so it is not rate limited.
	r.Group(func(r chi.Router) {
		r.Use(s.cors)
		const download, upload = "/v1/d/{token}", "/v1/u/{token}"
		const parts, complete = upload + "/parts", upload + "/complete"
		if len(d.Tokens.CORSOrigins) > 0 {
			r.Options(download, preflight(http.MethodGet, "Range, If-Range"))
			r.Options(upload, preflight("POST, DELETE", "Content-Type"))
			r.Options(parts, preflight(http.MethodPost, "Content-Type"))
			r.Options(complete, preflight(http.MethodPost, "Content-Type"))
		}
		r.With(s.limitTokens).Get(download, s.getSignedDownload) // streams: WriteIdle bounds it, not a route timeout.
		r.With(s.limitTokens).Post(upload, s.intakeUpload)       // streams: each part has a read deadline.
		r.With(s.limitTokens, s.withTimeout("abortMultipart", s.timeouts.Object)).Delete(upload, s.abortMultipart)
		r.With(s.limitTokens, s.withTimeout("getMultipartPartUrls", s.timeouts.Object)).Post(parts, s.multipartPartURLs)
		r.With(s.limitTokens, s.withTimeout("completeUpload", s.timeouts.Copy)).Post(complete, s.completeUpload)
	})

	r.Group(func(r chi.Router) {
		r.Use(s.authn)
		const objects = "/v1/stores/{store}/objects/*"
		r.Put(objects, s.putObject)
		r.Get(objects, s.getObject)
		r.With(s.withTimeout("listObjects", s.timeouts.List)).Get("/v1/stores/{store}/objects", s.listObjects)
		r.With(s.withTimeout("patchObjectMetadata", s.timeouts.Object)).Patch(objects, s.patchObjectMetadata)
		r.Post("/v1/stores/{store}/objects", s.createObject)
		const accessPath = "/v1/stores/{store}/access/*"
		r.With(s.withTimeout("getObjectAccess", s.timeouts.Object)).Get(accessPath, s.getObjectAccess)
		r.With(s.withTimeout("patchObjectAccess", s.timeouts.Copy)).Patch(accessPath, s.patchObjectAccess)
		r.With(s.withTimeout("headObject", s.timeouts.Object)).Head(objects, s.headObject)
		r.With(s.withTimeout("deleteObject", s.timeouts.Object)).Delete(objects, s.deleteObject)
		r.With(s.withTimeout("copyObject", s.timeouts.Copy)).Post("/v1/stores/{store}/copy", s.copyObject)
		r.With(s.withTimeout("moveObject", s.timeouts.Copy)).Post("/v1/stores/{store}/move", s.moveObject)
		r.With(s.withTimeout("mintUploadToken", s.timeouts.Object)).Post("/v1/stores/{store}/upload-tokens", s.mintUploadToken)
		r.With(s.withTimeout("mintDownloadUrl", s.timeouts.Object)).Post("/v1/stores/{store}/download-urls", s.mintDownloadURL)
		r.With(s.withTimeout("presignPut", s.timeouts.Object)).Post("/v1/stores/{store}/presign/put", s.presignPut)
		r.With(s.withTimeout("presignGet", s.timeouts.Object)).Post("/v1/stores/{store}/presign/get", s.presignGet)
		r.With(s.withTimeout("createMultipart", s.timeouts.Object)).Post("/v1/stores/{store}/multipart", s.createMultipart)
		r.With(s.withTimeout("batchDeleteObjects", s.timeouts.BatchDelete)).Post("/v1/stores/{store}/batch-delete", s.batchDeleteObjects)
	})
	return r
}
