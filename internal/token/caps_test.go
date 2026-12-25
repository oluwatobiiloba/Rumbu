package token

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

func TestCapsFor(t *testing.T) {
	c := DefaultCaps()
	for cls, want := range map[backend.Class]time.Duration{
		backend.ClassNone: 24 * time.Hour, backend.ClassInternal: 24 * time.Hour,
		backend.ClassPII: 15 * time.Minute, backend.ClassSensitive: 5 * time.Minute,
		backend.ClassUnset: 5 * time.Minute, 99: 5 * time.Minute,
	} {
		if got := c.For(cls); got != want {
			t.Errorf("For(%d) = %v, want %v", cls, got, want)
		}
	}
}

func TestGrant(t *testing.T) {
	c := DefaultCaps()
	for _, tc := range []struct {
		name    string
		cls     backend.Class
		seconds int64
		def     time.Duration
		ruleMax time.Duration
		want    time.Duration
	}{
		{"default", backend.ClassNone, 0, DefaultTTL, 0, 15 * time.Minute},
		{"default over the cap", backend.ClassSensitive, 0, DefaultTTL, 0, 5 * time.Minute},
		{"lower default", backend.ClassNone, 0, time.Minute, 0, time.Minute},
		{"below the cap", backend.ClassPII, 60, DefaultTTL, 0, time.Minute},
		{"at the cap", backend.ClassPII, 900, DefaultTTL, 0, 15 * time.Minute},
		{"above the cap", backend.ClassPII, 901, DefaultTTL, 0, 15 * time.Minute},
		{"longer than the default", backend.ClassNone, 7200, DefaultTTL, 0, 2 * time.Hour},
		{"huge", backend.ClassNone, math.MaxInt64, DefaultTTL, 0, 24 * time.Hour},
		{"rule below the cap", backend.ClassNone, 7200, DefaultTTL, time.Hour, time.Hour},
		{"rule above the cap", backend.ClassPII, 7200, DefaultTTL, time.Hour, 15 * time.Minute},
		{"rule with a fraction", backend.ClassNone, 100, DefaultTTL, 2500 * time.Millisecond, 2 * time.Second},
	} {
		if got, err := c.Grant(tc.cls, tc.seconds, tc.def, tc.ruleMax); err != nil || got != tc.want {
			t.Errorf("%s: %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	if _, err := c.Grant(backend.ClassNone, 10, DefaultTTL, 500*time.Millisecond); !errors.Is(err, ErrTooShort) {
		t.Errorf("sub-second rule: %v", err)
	}
}

func TestAllows(t *testing.T) {
	c := DefaultCaps()
	for _, tc := range []struct {
		cls      backend.Class
		lifetime time.Duration
		ruleMax  time.Duration
		want     bool
	}{
		{backend.ClassPII, 15 * time.Minute, 0, true},
		{backend.ClassPII, 15*time.Minute + time.Second, 0, false},
		{backend.ClassSensitive, 15 * time.Minute, 0, false},
		{backend.ClassNone, time.Hour, time.Hour, true},
		{backend.ClassNone, time.Hour, 59 * time.Minute, false},
		{backend.ClassPII, 20 * time.Minute, time.Hour, false},
		{backend.ClassNone, 0, 0, false},
	} {
		if got := c.Allows(tc.cls, tc.lifetime, tc.ruleMax); got != tc.want {
			t.Errorf("Allows(%v, %v, %v) = %v", tc.cls, tc.lifetime, tc.ruleMax, got)
		}
	}
}
