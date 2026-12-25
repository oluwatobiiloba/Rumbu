package transfer

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func TestDeleteManyOrderAndConcurrency(t *testing.T) {
	f := memfake.New()
	var keys []key.Key
	for i := range 20 {
		k := mustKey(t, fmt.Sprintf("k/%02d", i))
		seed(t, f, k, "x", nil, testHeaders)
		keys = append(keys, k)
	}
	boom := &backend.Error{Op: "Head", Kind: backend.ErrUnavailable}
	h := &hooked{Backend: f, headErr: func(k key.Key) error {
		if k == keys[3] {
			return boom
		}
		return nil
	}}
	release := f.Block("Delete")
	svc, _ := newSvc(testLimits(), Hooks{})

	done := make(chan []DeleteOutcome, 1)
	go func() { done <- svc.DeleteMany(context.Background(), h, keys) }()

	deadline := time.Now().Add(5 * time.Second)
	for f.PeakConcurrent("Delete") < 8 {
		if time.Now().After(deadline) {
			release()
			t.Fatalf("peak = %d, want 8", f.PeakConcurrent("Delete"))
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // give a ninth worker the chance to appear
	release()
	out := <-done

	if got := f.PeakConcurrent("Delete"); got != 8 {
		t.Errorf("peak = %d, want 8", got)
	}
	if len(out) != 20 {
		t.Fatalf("outcomes = %d", len(out))
	}
	for i, o := range out {
		if o.Key != keys[i] {
			t.Fatalf("outcome %d is for another key", i)
		}
		if i == 3 {
			if !errors.Is(o.Err, backend.ErrUnavailable) || o.Existing != nil {
				t.Errorf("outcome 3 = %+v", o)
			}
			if _, _, ok := f.Object("k/03"); !ok {
				t.Error("key 3 must not be deleted after a HEAD failure")
			}
			continue
		}
		if o.Err != nil || o.Existing == nil {
			t.Errorf("outcome %d = %+v", i, o)
		}
		if _, _, ok := f.Object(fmt.Sprintf("k/%02d", i)); ok {
			t.Errorf("key %d still exists", i)
		}
	}
	if got := count(f.Calls(), "Delete"); got != 19 {
		t.Errorf("Delete calls = %d, want 19", got)
	}
}

func TestDeleteManyDuplicatesAndMissing(t *testing.T) {
	f := memfake.New()
	a, b := mustKey(t, "a"), mustKey(t, "b")
	seed(t, f, a, "x", nil, testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	out := svc.DeleteMany(context.Background(), f, []key.Key{a, b, a})
	if len(out) != 2 || out[0].Key != a || out[1].Key != b {
		t.Fatalf("outcomes = %+v", out)
	}
	if out[0].Existing == nil || out[1].Existing != nil || out[0].Err != nil || out[1].Err != nil {
		t.Errorf("outcomes = %+v", out)
	}
	if got := count(f.Calls(), "Delete"); got != 2 {
		t.Errorf("Delete calls = %d, want 2", got)
	}
	if got := svc.DeleteMany(context.Background(), f, nil); len(got) != 0 {
		t.Errorf("empty input gave %v", got)
	}
}
