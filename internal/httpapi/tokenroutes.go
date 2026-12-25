package httpapi

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

// TokenSettings are what the signed-token mints and routes work with.
type TokenSettings struct {
	// Ring mints and verifies.
	Ring *token.Ring
	// Caps are the longest lifetimes per class.
	Caps token.Caps
	// RateLimit is per client address, on every token route together.
	RateLimit ratelimit.Config
	// UploadRateLimit is per upload token.
	UploadRateLimit ratelimit.Config
	// IntakeTTL is the lifetime of an intake token whose request names none.
	IntakeTTL time.Duration
	// CORSOrigins are the origins whose pages may call the token routes: exact
	// origins, or "*" alone. Empty turns CORS off.
	CORSOrigins []string
}

// The ADR 0016 section 3 actor types of the tokens.
const (
	actorSignedURL   = "signed_url"
	actorUploadToken = "upload_token"
	actorIntakeToken = "intake_token"
)

// limitTokens is step 1 of the token routes' check order: the rate limit per
// client address. A refusal is counted by the HTTP metrics, not audited.
func (s *server) limitTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.tokenLimiter.Allow(s.clientAddr.Addr(r)) {
			writeProblem(w, r, CodeRateLimited, "Too many requests. Retry shortly.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tokenCode maps an error of the token package to its problem code.
func tokenCode(err error) Code {
	switch {
	case errors.Is(err, token.ErrRevoked):
		return CodeTokenRevoked
	case errors.Is(err, token.ErrExpired):
		return CodeTokenExpired
	}
	return CodeTokenInvalid
}

// refuseToken answers 401 with c and audits rec as auth.fail. The detail is
// fixed per code: a token RumbuFS did not make and a real one that the current
// rules refuse get the same token_invalid.
func (s *server) refuseToken(w http.ResponseWriter, r *http.Request, rec audit.Record, c Code) {
	rec.Event, rec.Outcome, rec.Reason = audit.EventAuthFail, audit.OutcomeDeny, string(c)
	s.audit.Emit(rec)
	detail := "The token is not valid."
	if c == CodeTokenExpired {
		detail = "The token has expired."
	}
	writeProblem(w, r, c, detail)
}

// uploadToken runs steps 2 to 4 of the token routes' check order for an upload
// token: the token, its mode against the route's, and its rate limit. It
// answers the refusal itself. A token that did not verify names nobody, so its
// actor type is the route's.
func (s *server) uploadToken(w http.ResponseWriter, r *http.Request, want token.Mode) (u token.Upload, actor audit.Actor, ok bool) {
	u, err := s.tokens.Ring.VerifyUpload(chi.URLParam(r, "token"))
	mode := u.Mode
	if mode == 0 {
		mode = want
	}
	actor = audit.Actor{Type: actorUploadToken, ID: u.ID}
	if mode == token.Intake {
		actor.Type = actorIntakeToken
	}
	if err == nil && mode != want {
		err = token.ErrInvalid // it has its own routes.
	}
	if err != nil {
		s.refuseToken(w, r, s.recordAs(r, actor, "", "", "", ""), tokenCode(err))
		return token.Upload{}, actor, false
	}
	if !s.uploadLimiter.Allow(u.ID) {
		writeProblem(w, r, CodeRateLimited, "Too many requests with this token. Retry shortly.")
		return token.Upload{}, actor, false
	}
	return u, actor, true
}

const (
	headerAllowOrigin = "Access-Control-Allow-Origin"
	// corsExposed are the response headers a page may read besides the ones
	// every page can.
	corsExposed = "Accept-Ranges, Content-Disposition, Content-Length, Content-Range, ETag, Retry-After"
)

// cors lets pages of the configured origins read the token routes' answers,
// refusals included (R192). It never allows credentials: a token route has
// none. With no origins it adds nothing.
func (s *server) cors(next http.Handler) http.Handler {
	if len(s.tokens.CORSOrigins) == 0 {
		return next
	}
	star := slices.Contains(s.tokens.CORSOrigins, "*")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		allow := "*"
		if !star {
			h.Add("Vary", "Origin") // also on an answer without CORS headers, so no cache mixes the two.
			if allow = r.Header.Get("Origin"); !slices.Contains(s.tokens.CORSOrigins, allow) {
				allow = ""
			}
		}
		if allow != "" {
			h.Set(headerAllowOrigin, allow)
			h.Set("Access-Control-Expose-Headers", corsExposed)
		}
		next.ServeHTTP(w, r)
	})
}

// preflight answers a CORS preflight for a route behind cors. It looks at
// neither the token nor the backend.
func preflight(method, headers string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if h := w.Header(); h.Get(headerAllowOrigin) != "" {
			h.Set("Access-Control-Allow-Methods", method)
			h.Set("Access-Control-Allow-Headers", headers)
			h.Set("Access-Control-Max-Age", "600")
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
