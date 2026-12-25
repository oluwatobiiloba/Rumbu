package transfer

import (
	"context"
	"errors"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
)

const flipID = "01a26acc-5f60-7000-be11-21e9f5053d8d"

func public() access.AccessChange {
	return access.AccessChange{Visibility: backend.Public, VisibilitySet: true}
}

func TestSetAccessFlipKeepsEverything(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "docs/a")
	seed(t, f, k, "hello", srcMeta(backend.Meta{Class: backend.ClassNone, KeyGenerated: true, ID: flipID}, map[string]string{"x-team": "a"}), testHeaders)
	_, before, _ := f.Object("docs/a")
	svc, _ := newSvc(testLimits(), Hooks{})
	h := &hooked{Backend: f}

	res, err := svc.SetAccess(context.Background(), h, access.DefaultPolicy(), k, public())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Meta.Visibility != backend.Public || res.Eff.Visibility != backend.Public || res.Meta.ID != flipID {
		t.Errorf("result = %+v", res)
	}
	_, after, _ := f.Object("docs/a")
	if after["rumbufs-visibility"] != "public" || after["x-team"] != "a" {
		t.Errorf("metadata = %v", after)
	}
	for _, n := range []string{"rumbufs-id", "rumbufs-key", "rumbufs-v"} {
		if after[n] != before[n] {
			t.Errorf("%s = %q, was %q", n, after[n], before[n])
		}
	}
	if got := headInfo(t, f, k).Headers(); got != testHeaders {
		t.Errorf("headers = %+v", got)
	}
	if len(h.copies) != 1 || h.copies[0].opts.IfMatch == "" {
		t.Errorf("copies = %+v, want one conditional copy", h.copies)
	}
}

func TestSetAccessNoopMakesNoCopy(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "a")
	seed(t, f, k, "x", backend.Meta{Class: backend.ClassNone, ID: flipID}.Encode(), testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	h := &hooked{Backend: f}
	res, err := svc.SetAccess(context.Background(), h, access.DefaultPolicy(), k, access.AccessChange{Visibility: backend.Private, VisibilitySet: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed || len(h.copies) != 0 || res.Meta.ID != flipID {
		t.Errorf("res = %+v, copies %d", res, len(h.copies))
	}
}

func TestSetAccessStampsIDWhenMissing(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "a")
	seed(t, f, k, "x", map[string]string{"x-team": "a"}, testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.SetAccess(context.Background(), f, access.DefaultPolicy(), k, access.AccessChange{Class: backend.ClassNone})
	if err != nil {
		t.Fatal(err)
	}
	_, meta, _ := f.Object("a")
	if res.Meta.ID == "" || meta["rumbufs-id"] != res.Meta.ID || meta["rumbufs-classification"] != "none" {
		t.Errorf("meta = %v, res %+v", meta, res.Meta)
	}
}

func TestSetAccessRefusals(t *testing.T) {
	svc, _ := newSvc(testLimits(), Hooks{})
	t.Run("missing", func(t *testing.T) {
		_, err := svc.SetAccess(context.Background(), memfake.New(), access.DefaultPolicy(), mustKey(t, "a"), public())
		if !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("pii under a caller key", func(t *testing.T) {
		f := memfake.New()
		k := mustKey(t, "a")
		seed(t, f, k, "x", backend.Meta{Class: backend.ClassPII, ID: flipID}.Encode(), testHeaders)
		res, err := svc.SetAccess(context.Background(), f, access.DefaultPolicy(), k, public())
		if !errors.Is(err, access.ErrPublicPIINeedsOpaqueKey) || res.Meta.ID != flipID {
			t.Fatalf("err = %v, id %q", err, res.Meta.ID)
		}
	})
	t.Run("too large", func(t *testing.T) {
		f := memfake.New()
		k := mustKey(t, "a")
		seed(t, f, k, "12345678901", backend.Meta{ID: flipID}.Encode(), testHeaders)
		l := testLimits()
		l.MaxSingleCopy = 10
		s, _ := newSvc(l, Hooks{})
		base := count(f.Calls(), "Copy")
		_, err := s.SetAccess(context.Background(), f, access.DefaultPolicy(), k, public())
		if !errors.Is(err, ErrRequiresIndex) || count(f.Calls(), "Copy") != base {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestSetAccessNoChangeOverMaxSingleCopy(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "a")
	seed(t, f, k, "12345678901", backend.Meta{Class: backend.ClassNone, Visibility: backend.Public, ID: flipID}.Encode(), testHeaders)
	l := testLimits()
	l.MaxSingleCopy = 10
	s, _ := newSvc(l, Hooks{})
	base := count(f.Calls(), "Copy")
	res, err := s.SetAccess(context.Background(), f, access.DefaultPolicy(), k, public())
	if err != nil || res.Changed || count(f.Calls(), "Copy") != base {
		t.Fatalf("err = %v, changed %v, copies %d", err, res.Changed, count(f.Calls(), "Copy")-base)
	}
}

func TestSetAccessStaleRetriesOnceThenConflict(t *testing.T) {
	stale := &backend.Error{Op: "Copy", Kind: backend.ErrPreconditionFailed}
	for _, n := range []int{1, 2} {
		f := memfake.New()
		k := mustKey(t, "a")
		seed(t, f, k, "x", backend.Meta{Class: backend.ClassNone, ID: flipID}.Encode(), testHeaders)
		f.FailN("Copy", stale, n)
		svc, _ := newSvc(testLimits(), Hooks{})
		res, err := svc.SetAccess(context.Background(), f, access.DefaultPolicy(), k, public())
		if n == 1 && (err != nil || !res.Changed) {
			t.Errorf("one 412: err = %v", err)
		}
		if n == 2 && (!errors.Is(err, ErrCopyConflict) || res.Meta.ID != flipID) {
			t.Errorf("two 412: err = %v, id %q", err, res.Meta.ID)
		}
	}
}

func TestSetAccessUnverifiedFiresHook(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "a")
	seed(t, f, k, "x", backend.Meta{Class: backend.ClassNone, ID: flipID}.Encode(), testHeaders)
	f.Unverified("Copy", true)
	var ops []string
	svc, _ := newSvc(testLimits(), Hooks{PostWriteUnverified: func(_ context.Context, op string) { ops = append(ops, op) }})
	res, err := svc.SetAccess(context.Background(), f, access.DefaultPolicy(), k, public())
	if err != nil || res.Info.ETag == "" || len(ops) != 1 || ops[0] != "Copy" {
		t.Fatalf("err = %v, info %+v, ops %v", err, res.Info, ops)
	}
}
