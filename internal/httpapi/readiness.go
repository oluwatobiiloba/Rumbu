package httpapi

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

// Production defaults (C12). They are not configurable in alpha.1.
const (
	defaultInterval = 15 * time.Second
	defaultJitter   = 0.10
	defaultTimeout  = 5 * time.Second
)

// Checker is the per-store readiness probe (a HeadBucket call).
type Checker interface {
	CheckBucket(ctx context.Context) error
}

// Timing sets the readiness schedule. A zero field takes its default; Jitter
// is the largest fraction of Interval added or removed from each wait.
type Timing struct {
	Interval time.Duration
	Jitter   float64
	Timeout  time.Duration
}

// Readiness runs background store checks and reports the cached result. It
// never calls a backend from a request.
type Readiness struct {
	stores     map[string]Checker
	onDegraded func(store string, degraded bool)
	t          Timing

	mu       sync.Mutex
	started  bool
	draining bool
	degraded map[string]bool
}

// NewReadiness returns a Readiness with the production timing. onDegraded
// (may be nil) is called with each store's result after every round.
func NewReadiness(stores map[string]Checker, onDegraded func(store string, degraded bool)) *Readiness {
	return (&Readiness{
		stores:     stores,
		onDegraded: onDegraded,
		degraded:   map[string]bool{},
	}).WithTiming(Timing{})
}

// WithTiming overrides the schedule, for tests. Call it before Run.
func (r *Readiness) WithTiming(t Timing) *Readiness {
	if t.Interval <= 0 {
		t.Interval = defaultInterval
	}
	if t.Jitter <= 0 {
		t.Jitter = defaultJitter
	}
	if t.Timeout <= 0 {
		t.Timeout = defaultTimeout
	}
	r.t = t
	return r
}

// next is the wait before the next round: Interval plus or minus up to Jitter.
func (r *Readiness) next() time.Duration {
	span := float64(r.t.Interval) * r.t.Jitter
	return r.t.Interval + time.Duration((rand.Float64()*2-1)*span) //nolint:gosec // jitter, not security.
}

// Run checks every store once, then again after each jittered interval, until
// ctx is done.
func (r *Readiness) Run(ctx context.Context) {
	r.round(ctx)
	for {
		timer := time.NewTimer(r.next())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			r.round(ctx)
		}
	}
}

// round checks all stores concurrently, each under its own timeout. A check
// that ignores its context still ends at the timeout and counts as degraded.
func (r *Readiness) round(ctx context.Context) {
	type result struct {
		store    string
		degraded bool
	}
	out := make(chan result, len(r.stores))
	for name, c := range r.stores {
		go func() {
			cctx, cancel := context.WithTimeout(ctx, r.t.Timeout)
			defer cancel()
			errc := make(chan error, 1)
			go func() {
				defer func() {
					if recover() != nil { // nothing above a goroutine recovers.
						errc <- transfer.ErrWorkerPanic
					}
				}()
				errc <- c.CheckBucket(cctx)
			}()
			select {
			case err := <-errc:
				out <- result{name, err != nil}
			case <-cctx.Done():
				out <- result{name, true}
			}
		}()
	}
	res := make(map[string]bool, len(r.stores))
	for range r.stores {
		x := <-out
		res[x.store] = x.degraded
	}
	if ctx.Err() != nil {
		return // shutting down: keep the last known state
	}
	r.mu.Lock()
	r.degraded = res
	r.started = true
	r.mu.Unlock()
	if r.onDegraded != nil {
		for s, d := range res {
			r.onDegraded(s, d)
		}
	}
}

// Drain marks the process as draining; /ready answers 503 from now on.
func (r *Readiness) Drain() {
	r.mu.Lock()
	r.draining = true
	r.mu.Unlock()
}

// Status returns "starting", "ok" or "draining" and the sorted names of the
// degraded stores.
func (r *Readiness) Status() (status string, degraded []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s, d := range r.degraded {
		if d {
			degraded = append(degraded, s)
		}
	}
	slices.Sort(degraded)
	switch {
	case r.draining:
		return "draining", degraded
	case !r.started:
		return "starting", degraded
	default:
		return "ok", degraded
	}
}
