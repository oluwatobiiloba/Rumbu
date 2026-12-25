package httpapi

import (
	"context"
	"net/http"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
)

const unauthenticatedDetail = "A valid API key is required."

// actorAPIKey is the ADR 0016 section 3 actor type for an API key.
const actorAPIKey = "api_key"

// authenticate is step 1 of the check order. On failure it writes the one
// fixed 401 (identical for every failure apart from request_id), sets
// WWW-Authenticate: Bearer and emits the auth.fail audit line.
func (s *server) authenticate(w http.ResponseWriter, r *http.Request) (auth.Principal, bool) {
	p, keyID, ok := s.verifier.Verify(r.Header.Get("Authorization"))
	if ok {
		return p, true
	}
	s.audit.Emit(audit.Record{
		Event:     audit.EventAuthFail,
		Outcome:   audit.OutcomeDeny,
		Reason:    string(CodeUnauthenticated),
		Actor:     audit.Actor{Type: actorAPIKey, ID: keyID},
		RequestID: requestIDFrom(r.Context()),
		ClientIP:  s.clientIP(r),
	})
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeProblem(w, r, CodeUnauthenticated, unauthenticatedDetail)
	return auth.Principal{}, false
}

// authn is the /v1 middleware: authenticate, then pass the principal on in
// the request context.
func (s *server) authn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	})
}

// principalFrom returns the principal that authn stored.
func principalFrom(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalKey).(auth.Principal)
	return p, ok
}
