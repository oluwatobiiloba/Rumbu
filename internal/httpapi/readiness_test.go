package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeChecker struct {
	fn func(ctx context.Context) error
}

func (f fakeChecker) CheckBucket(ctx context.Context) error { return f.fn(ctx) }

func fastTiming() Timing {
	return Timing{Interval: 20 * time.Millisecond, Jitter: 0.1, Timeout: 100 * time.Millisecond}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

type readyBody struct {
	Status   string   `json:"status"`
	Degraded []string `json:"degraded"`
}

func getReady(t *testing.T, hn *harness) (int, readyBody) {
	t.Helper()
	resp, body := hn.do(http.MethodGet, "/ready", "")
	var rb readyBody
	if err := json.Unmarshal(body, &rb); err != nil {
		t.Fatalf("/ready body %s: %v", body, err)
	}
	return resp.StatusCode, rb
}

func TestReady(t *testing.T) {
	hn := newHarness(t)
	var fail atomic.Bool
	release := make(chan struct{})
	var first atomic.Bool
	hn.ready = NewReadiness(map[string]Checker{"files": fakeChecker{func(context.Context) error {
		if first.CompareAndSwap(false, true) {
			<-release // hold the first round open
		}
		if fail.Load() {
			return errors.New("bucket gone")
		}
		return nil
	}}}, func(store string, degraded bool) {
		v := 0.0
		if degraded {
			v = 1
		}
		hn.metrics.StoreDegraded.WithLabelValues(store).Set(v)
	}).WithTiming(fastTiming())
	hn.deps.Readiness = hn.ready
	hn.h = New(hn.deps)

	code, rb := getReady(t, hn)
	if code != 503 || rb.Status != "starting" {
		t.Fatalf("before Run: %d %+v", code, rb)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { hn.ready.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	if code, rb = getReady(t, hn); code != 503 || rb.Status != "starting" {
		t.Fatalf("first round still open: %d %+v", code, rb)
	}
	close(release)
	eventually(t, "ready", func() bool { s, _ := hn.ready.Status(); return s == "ok" })
	if code, rb = getReady(t, hn); code != 200 || rb.Status != "ok" || rb.Degraded == nil || len(rb.Degraded) != 0 {
		t.Fatalf("healthy: %d %+v", code, rb)
	}

	fail.Store(true)
	eventually(t, "degraded", func() bool { _, d := hn.ready.Status(); return len(d) == 1 })
	if code, rb = getReady(t, hn); code != 200 || rb.Status != "ok" || len(rb.Degraded) != 1 || rb.Degraded[0] != "files" {
		t.Fatalf("degraded: %d %+v", code, rb)
	}
	_, metrics := hn.do(http.MethodGet, "/metrics", "")
	if !strings.Contains(string(metrics), `rumbufs_store_degraded{store="files"} 1`) {
		t.Errorf("gauge not 1:\n%s", metrics)
	}

	fail.Store(false)
	eventually(t, "recovery", func() bool { _, d := hn.ready.Status(); return len(d) == 0 })
	_, metrics = hn.do(http.MethodGet, "/metrics", "")
	if !strings.Contains(string(metrics), `rumbufs_store_degraded{store="files"} 0`) {
		t.Errorf("gauge not 0 after recovery:\n%s", metrics)
	}

	hn.ready.Drain()
	if code, rb = getReady(t, hn); code != 503 || rb.Status != "draining" {
		t.Fatalf("draining: %d %+v", code, rb)
	}
}

func TestReadyCheckThatNeverReturnsIsDegraded(t *testing.T) {
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	r := NewReadiness(map[string]Checker{
		"slow": fakeChecker{func(context.Context) error { <-stuck; return nil }}, // ignores its context
		"fine": fakeChecker{func(context.Context) error { return nil }},
	}, nil).WithTiming(Timing{Interval: time.Hour, Timeout: 50 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "first round", func() bool { s, _ := r.Status(); return s == "ok" })
	if _, d := r.Status(); len(d) != 1 || d[0] != "slow" {
		t.Errorf("degraded = %v, want [slow]", d)
	}
}

func TestReadyDegradedIsSorted(t *testing.T) {
	bad := fakeChecker{func(context.Context) error { return errors.New("x") }}
	r := NewReadiness(map[string]Checker{"b": bad, "c": bad, "a": bad}, nil).WithTiming(Timing{Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "first round", func() bool { s, _ := r.Status(); return s == "ok" })
	if _, d := r.Status(); strings.Join(d, ",") != "a,b,c" {
		t.Errorf("degraded = %v", d)
	}
}

func TestReadinessDefaults(t *testing.T) {
	r := NewReadiness(nil, nil)
	if r.t.Interval != 15*time.Second || r.t.Timeout != 5*time.Second || r.t.Jitter != 0.1 {
		t.Errorf("defaults = %+v", r.t)
	}
	if got := r.next(); got < 13500*time.Millisecond || got > 16500*time.Millisecond {
		t.Errorf("next = %v, want 15s +-10%%", got)
	}
}

func TestReadyCheckThatPanicsIsDegraded(t *testing.T) {
	r := NewReadiness(map[string]Checker{
		"bad":  fakeChecker{func(context.Context) error { panic("x") }},
		"fine": fakeChecker{func(context.Context) error { return nil }},
	}, nil).WithTiming(Timing{Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "first round", func() bool { s, _ := r.Status(); return s == "ok" })
	if _, d := r.Status(); len(d) != 1 || d[0] != "bad" {
		t.Errorf("degraded = %v, want [bad]", d)
	}
}
