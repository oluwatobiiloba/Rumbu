package token

import (
	"errors"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// DefaultTTL is the lifetime of a token whose request names none, before the
// caps apply.
const DefaultTTL = 15 * time.Minute

// ErrTooShort means a rule allows no lifetime of a whole second.
var ErrTooShort = errors.New("no token lifetime is allowed")

// Caps are the longest token lifetimes per class (ADR 0012 section 5).
type Caps struct{ None, Internal, PII, Sensitive time.Duration }

// DefaultCaps returns the built-in caps. Config can only lower them.
func DefaultCaps() Caps {
	return Caps{None: 24 * time.Hour, Internal: 24 * time.Hour, PII: 15 * time.Minute, Sensitive: 5 * time.Minute}
}

// For returns the cap of an effective class. A class that is unset or unknown
// gets the sensitive cap.
func (c Caps) For(cls backend.Class) time.Duration {
	switch cls {
	case backend.ClassNone:
		return c.None
	case backend.ClassInternal:
		return c.Internal
	case backend.ClassPII:
		return c.PII
	case backend.ClassUnset, backend.ClassSensitive:
		return c.Sensitive
	}
	return c.Sensitive
}

// limit is the longest lifetime for cls under a rule maximum; 0 is no rule.
func (c Caps) limit(cls backend.Class, ruleMax time.Duration) time.Duration {
	if m := c.For(cls); ruleMax <= 0 || m < ruleMax {
		return m
	}
	return ruleMax
}

// Grant returns the lifetime to mint: the requested seconds, or def when none
// are requested, clamped to the class cap and the rules' signed_url_max_ttl
// (0 when no rule sets one), in whole seconds.
func (c Caps) Grant(cls backend.Class, seconds int64, def, ruleMax time.Duration) (time.Duration, error) {
	ttl := c.limit(cls, ruleMax)
	want := def
	if seconds > 0 {
		// Compare in seconds: a huge request must not overflow a Duration.
		if seconds >= int64(ttl/time.Second)+1 {
			want = ttl
		} else {
			want = time.Duration(seconds) * time.Second
		}
	}
	ttl = min(ttl, want).Truncate(time.Second)
	if ttl <= 0 {
		return 0, ErrTooShort
	}
	return ttl, nil
}

// Allows reports whether a token minted for lifetime may still be used for an
// object of cls under the rules in force now. A token over the limit is
// refused, never trimmed.
func (c Caps) Allows(cls backend.Class, lifetime, ruleMax time.Duration) bool {
	return lifetime > 0 && lifetime <= c.limit(cls, ruleMax)
}
