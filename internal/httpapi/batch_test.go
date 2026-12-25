package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func (hn *harness) batch(keys []string, hdr ...string) resp {
	hn.t.Helper()
	b, _ := json.Marshal(map[string][]string{"keys": keys})
	return hn.post("batch-delete", string(b), hdr...)
}

func TestBatchDeleteMixed(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.audit.Reset()
	r := hn.batch([]string{"docs/a", "docs/missing", "a/../b", ".rumbufs/x", "docs/a"}, "Idempotency-Key", "k")
	want := `{"deleted":["docs/a","docs/missing"],"errors":[{"key":"a/../b","code":"invalid_key"},{"key":".rumbufs/x","code":"reserved_prefix"}]}`
	if r.Status != 200 || string(r.Body) != want {
		t.Fatalf("batch = %d %s, want %s", r.Status, r.Body, want)
	}
	if _, _, ok := hn.mem.Object("docs/a"); ok {
		t.Error("docs/a still exists")
	}
	var deletes, denies int
	for _, l := range hn.onlyAudit(3) {
		switch {
		case l["event"] == audit.EventObjectDelete && l["outcome"] == "allow":
			deletes++
		case l["event"] == audit.EventPolicyDeny && l["reason"] == "reserved_prefix":
			denies++
		}
	}
	if deletes != 2 || denies != 1 {
		t.Errorf("audit: %d deletes, %d denies: %s", deletes, denies, hn.audit.String())
	}
	if strings.Contains(hn.audit.String(), "docs/") {
		t.Errorf("audit carries a raw key: %s", hn.audit.String())
	}
}

func TestBatchDeleteOutsidePrefix403(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.put("other/b", "x")
	docs := hn.addKey([]auth.Scope{auth.ObjectsDelete}, "docs/")
	before := len(hn.mem.Calls())
	hn.audit.Reset()
	hn.wantProblem(hn.batch([]string{"docs/a", "nope/..", "other/b"}, "Authorization", docs), 403, "prefix_not_allowed")
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventPolicyDeny || l["reason"] != "prefix_not_allowed" {
		t.Errorf("audit = %v", l)
	}
	if _, _, ok := hn.mem.Object("docs/a"); !ok {
		t.Error("docs/a was deleted")
	}
}

func TestBatchDeleteNeedsDeleteScope(t *testing.T) {
	hn := newHarness(t)
	rw := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite})
	hn.wantProblem(hn.batch([]string{"a"}, "Authorization", rw), 403, "scope_missing")
}

func TestBatchDelete1001Is413(t *testing.T) {
	hn := newHarness(t)
	mk := func(n int) []string {
		keys := make([]string, n)
		for i := range keys {
			keys[i] = fmt.Sprintf("k/%d", i)
		}
		return keys
	}
	hn.wantProblem(hn.batch(mk(1001)), 413, "payload_too_large")
	if r := hn.batch(mk(1000)); r.Status != 200 {
		t.Errorf("1000 keys = %d %s", r.Status, r.Body)
	}
}

func TestBatchDeleteEmpty400(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.batch([]string{}), 400, "invalid_request")
	hn.wantProblem(hn.post("batch-delete", `{}`), 400, "invalid_request")
}

func TestBatchDeleteBodyOver4MiB413(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.post("batch-delete", `{"keys":["`+strings.Repeat("a", 4<<20)+`"]}`), 413, "payload_too_large")
}

// failDelete is a backend that cannot delete one key.
type failDelete struct {
	*memfake.Fake
	bad string
}

func (f failDelete) Delete(ctx context.Context, k key.Key) error {
	if k.Raw() == f.bad {
		return &backend.Error{Op: "Delete", Kind: backend.ErrUnavailable, Cause: "boom"}
	}
	return f.Fake.Delete(ctx, k)
}

func TestBatchDeletePerKeyBackendError(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	hn.put("b", "x")
	hn.put("c", "x")
	hn.deps.Stores["files"] = failDelete{hn.mem, "b"}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	r := hn.batch([]string{"a", "b", "c"})
	want := `{"deleted":["a","c"],"errors":[{"key":"b","code":"backend_unavailable"}]}`
	if r.Status != 200 || string(r.Body) != want {
		t.Fatalf("batch = %d %s, want %s", r.Status, r.Body, want)
	}
	var errs int
	for _, l := range hn.onlyAudit(3) {
		if l["event"] != audit.EventObjectDelete {
			t.Errorf("audit = %v", l)
		}
		if l["outcome"] == "error" {
			errs++
			if l["reason"] != "backend_unavailable" || l["key_hmac"] != hmacOf(t, "b") {
				t.Errorf("error line = %v", l)
			}
		}
	}
	if errs != 1 {
		t.Errorf("%d error lines", errs)
	}
	if _, _, ok := hn.mem.Object("b"); !ok {
		t.Error("b was deleted")
	}
}

// cutShort is a backend whose Delete of "c" waits until "a" and "b" are
// deleted, then runs onReady and waits for the request context to end.
type cutShort struct {
	*memfake.Fake
	done    *sync.WaitGroup
	onReady func()
}

func (f cutShort) Delete(ctx context.Context, k key.Key) error {
	if k.Raw() != "c" {
		err := f.Fake.Delete(ctx, k)
		f.done.Done()
		return err
	}
	f.done.Wait()
	if f.onReady != nil {
		f.onReady()
	}
	<-ctx.Done()
	return ctx.Err()
}

// checkCutShort checks one object.delete line per key: a and b allowed, c an
// error with reason backend_unavailable.
func checkCutShort(t *testing.T, hn *harness) {
	t.Helper()
	byKey := map[any]map[string]any{}
	for _, l := range hn.onlyAudit(3) {
		if l["event"] != audit.EventObjectDelete {
			t.Errorf("audit = %v", l)
		}
		byKey[l["key_hmac"]] = l
	}
	for _, k := range []string{"a", "b"} {
		if l := byKey[hmacOf(t, k)]; l == nil || l["outcome"] != "allow" {
			t.Errorf("%s line = %v", k, l)
		}
	}
	if l := byKey[hmacOf(t, "c")]; l == nil || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("c line = %v", l)
	}
}

func TestBatchDeleteClientGoneAuditsEveryKey(t *testing.T) {
	hn := newHarness(t)
	for _, k := range []string{"a", "b", "c"} {
		hn.put(k, "x")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	hn.deps.Stores["files"] = cutShort{hn.mem, &wg, cancel}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.logs.Reset()
	b, _ := json.Marshal(map[string][]string{"keys": {"a", "b", "c"}})
	r := hn.objCtx(ctx, http.MethodPost, "/v1/stores/files/batch-delete", b, "Content-Type", "application/json")
	if len(r.Body) != 0 {
		t.Errorf("a response was written: %d %q", r.Status, r.Body)
	}
	if !strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("access log has no 499: %s", hn.logs.String())
	}
	checkCutShort(t, hn)
}

func TestBatchDeleteRouteTimeoutAuditsEveryKey(t *testing.T) {
	hn := newHarness(t)
	hn.timeouts.BatchDelete = 100 * time.Millisecond
	hn.rebuild()
	for _, k := range []string{"a", "b", "c"} {
		hn.put(k, "x")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	hn.deps.Stores["files"] = cutShort{hn.mem, &wg, nil}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.wantProblem(hn.batch([]string{"a", "b", "c"}), 503, "backend_unavailable")
	checkCutShort(t, hn)
}
