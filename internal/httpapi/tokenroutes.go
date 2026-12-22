package httpapi

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbu/internal/token"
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
// fixed per code: a token Rumbu did not make and a real one that the current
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
