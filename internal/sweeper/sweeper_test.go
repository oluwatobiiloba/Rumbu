package sweeper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

func TestMain(m *testing.M) {
	key.Init([]byte("0123456789abcdef0123456789abcdef"))
	os.Exit(m.Run())
}

// output is a buffer the sweeper writes and the test reads.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// rig runs a sweeper inside a synctest bubble, where time only passes when
// every goroutine waits.
type rig struct {
	t          *testing.T
	audit, log output
	mu         sync.Mutex
	counts     map[string]int
	stop       context.CancelFunc
	done       chan struct{}
}

func run(t *testing.T, stores ...Store) *rig {
	t.Helper()
	r := &rig{t: t, counts: map[string]int{}, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	o := Options{
		Stores: stores, MaxAge: 48 * time.Hour, Interval: time.Hour,
		Audit: audit.NewLogger(&r.audit, "r1", false, time.Now),
		Log:   slog.New(slog.NewJSONHandler(&r.log, nil)),
		Count: func(store, result string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.counts[store+" "+result]++
		},
	}
	go func() { defer close(r.done); Run(ctx, o) }()
	t.Cleanup(func() { cancel(); <-r.done })
	return r
}

func (r *rig) want(counts map[string]int) {
	r.t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if fmt.Sprint(r.counts) != fmt.Sprint(counts) {
		r.t.Errorf("counts = %v, want %v", r.counts, counts)
	}
}

func lines(t *testing.T, b *output) []map[string]any {
	t.Helper()
	synctest.Wait()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if l == "" {
			continue
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func mustKey(t *testing.T, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func open(t *testing.T, b backend.Backend, k string) {
	t.Helper()
	if _, err := b.CreateMultipart(context.Background(), mustKey(t, k), backend.PutOptions{}); err != nil {
		t.Fatal(err)
	}
}

func calls(f *memfake.Fake, op string) (n int) {
	for _, c := range f.Calls() {
		if strings.HasPrefix(c, op) {
			n++
		}
	}
	return n
}

func TestSweepByAge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		open(t, f, "docs/secret name")
		time.Sleep(2 * time.Hour)
		open(t, f, "young")
		r := run(t, Store{"files", f})
		time.Sleep(45 * time.Hour) // 47 h and 45 h old.
		if n := f.OpenUploads(); n != 2 || calls(f, "ListMultipartUploads") < 40 {
			t.Fatalf("%d open after %d sweeps", n, calls(f, "ListMultipartUploads"))
		}
		r.want(map[string]int{})
		time.Sleep(2*time.Hour + firstWithin) // the older one passes 49 h.
		r.want(map[string]int{"files aborted": 1})
		if n := f.OpenUploads(); n != 1 {
			t.Errorf("%d open, want the young one", n)
		}
		l := lines(t, &r.audit)
		if len(l) != 1 {
			t.Fatalf("audit = %v", l)
		}
		actor, _ := l[0]["actor"].(map[string]any)
		if l[0]["event"] != audit.EventUploadAbort || l[0]["outcome"] != "allow" || actor["type"] != "system" || actor["id"] != "sweeper" ||
			l[0]["store"] != "files" || l[0]["key_hmac"] == "redacted" || l[0]["key_hmac"] != (key.Ref{Store: "files", Key: mustKey(t, "docs/secret name")}).HMAC() {
			t.Errorf("audit = %v", l[0])
		}
		logs := lines(t, &r.log)
		if len(logs) != 1 || logs[0]["level"] != "INFO" || logs[0]["store"] != "files" || logs[0]["aborted"] != 1.0 {
			t.Errorf("log = %v", logs)
		}
		if strings.Contains(r.log.String()+r.audit.String(), "secret") {
			t.Error("a key is in the log")
		}
	})
}

func TestSweepStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		open(t, f, "a")
		r := run(t, Store{"files", f})
		time.Sleep(3 * time.Hour)
		r.stop()
		<-r.done
		n := calls(f, "ListMultipartUploads")
		time.Sleep(100 * time.Hour)
		if calls(f, "ListMultipartUploads") != n || f.OpenUploads() != 1 {
			t.Error("it sweeps after the stop")
		}
	})
	for _, op := range []string{"ListMultipartUploads", "AbortMultipart"} {
		synctest.Test(t, func(t *testing.T) {
			f := memfake.New()
			open(t, f, "a")
			time.Sleep(49 * time.Hour)
			release := f.Block(op)
			defer release()
			r := run(t, Store{"files", f})
			for range firstWithin / time.Second {
				if time.Sleep(time.Second); calls(f, op) == 1 {
					break
				}
			}
			if calls(f, op) != 1 {
				t.Fatalf("no %s is running", op)
			}
			r.stop()
			<-r.done // a stop does not wait for the store.
			if r.want(map[string]int{}); r.log.String()+r.audit.String() != "" {
				t.Errorf("%s: a stop is reported as a failure: %s%s", op, r.log.String(), r.audit.String())
			}
		})
	}
}

// TestSweepHangingStore: a call that never answers ends by its own limit.
func TestSweepHangingStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		open(t, f, "a")
		time.Sleep(49 * time.Hour)
		release := f.Block("ListMultipartUploads")
		r := run(t, Store{"files", f})
		time.Sleep(firstWithin + callTimeout)
		if l := lines(t, &r.log); len(l) != 1 || l[0]["level"] != "WARN" || l[0]["err_type"] == nil && l[0]["kind"] == nil {
			t.Errorf("log = %v", l)
		}
		release()
		time.Sleep(time.Hour)
		r.want(map[string]int{"files aborted": 1})
	})
}

// TestSweepSurvivesFailures: a failure ends neither the sweeps nor the sweep of
// another store.
func TestSweepSurvivesFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bad, good := memfake.New(), memfake.New()
		open(t, bad, "a")
		open(t, good, "a")
		time.Sleep(49 * time.Hour)
		bad.Fail("ListMultipartUploads", &backend.Error{Op: "ListMultipartUploads", Kind: backend.ErrUnavailable, Cause: "status 403"})
		r := run(t, Store{"bad", bad}, Store{"good", good})
		time.Sleep(firstWithin)
		r.want(map[string]int{"good aborted": 1})
		var warned bool
		for _, l := range lines(t, &r.log) {
			warned = warned || l["level"] == "WARN" && l["store"] == "bad" && l["op"] == "ListMultipartUploads" && l["cause"] == "status 403"
		}
		if !warned {
			t.Errorf("the failed listing is not logged: %s", r.log.String())
		}
		bad.Fail("ListMultipartUploads", nil)
		time.Sleep(time.Hour)
		r.want(map[string]int{"good aborted": 1, "bad aborted": 1})
	})
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		for i := range 3 {
			open(t, f, fmt.Sprint(i))
		}
		time.Sleep(49 * time.Hour)
		f.FailN("AbortMultipart", &backend.Error{Op: "AbortMultipart", Kind: backend.ErrUnavailable}, 1)
		r := run(t, Store{"files", f})
		time.Sleep(firstWithin)
		r.want(map[string]int{"files failed": 1, "files aborted": 2})
		if l := lines(t, &r.audit); len(l) != 3 || l[0]["outcome"] != "error" || l[0]["reason"] != "backend_unavailable" || l[1]["outcome"] != "allow" {
			t.Errorf("audit = %v", l)
		}
		if l := lines(t, &r.log); len(l) != 1 || l[0]["level"] != "WARN" || l[0]["failed"] != 1.0 || l[0]["aborted"] != 2.0 {
			t.Errorf("log = %v", l)
		}
		time.Sleep(time.Hour)
		r.want(map[string]int{"files failed": 1, "files aborted": 3})
	})
}

// TestSweepGivesUp: a store that refuses every abort is not asked once per
// upload, but a failure here and there does not add up.
func TestSweepGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		for i := range 20 {
			open(t, f, fmt.Sprint(i))
		}
		time.Sleep(49 * time.Hour)
		f.Fail("AbortMultipart", &backend.Error{Op: "AbortMultipart", Kind: backend.ErrUnavailable})
		r := run(t, Store{"files", f})
		time.Sleep(firstWithin)
		r.want(map[string]int{"files failed": maxFailures})
	})
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		for i := range 20 {
			open(t, f, fmt.Sprint(i))
		}
		time.Sleep(49 * time.Hour)
		r := run(t, Store{"files", &flaky{Backend: f}})
		time.Sleep(firstWithin)
		r.want(map[string]int{"files failed": 10, "files aborted": 10})
	})
}

// TestSweepPassesStuckUploads: uploads that RumbuFS may not abort do not hide the
// ones behind them, and are tried again later. The store gives an upload another
// ID in every listing, as R2 does.
func TestSweepPassesStuckUploads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		for i := range 12 {
			open(t, f, fmt.Sprintf("backups/%02d", i))
		}
		for i := range 3 {
			open(t, f, fmt.Sprintf("docs/%d", i))
		}
		time.Sleep(49 * time.Hour)
		r := run(t, Store{"files", &newIDs{Backend: denied{f, "backups/"}}})
		time.Sleep(firstWithin)
		r.want(map[string]int{"files failed": maxFailures})
		time.Sleep(2 * time.Hour)
		r.want(map[string]int{"files failed": 12, "files aborted": 3})
		time.Sleep(time.Hour) // the third sweep reached the end, so it starts over.
		r.want(map[string]int{"files failed": 12 + maxFailures, "files aborted": 3})
	})
}

// newIDs lists every upload under an ID that was never used before.
type newIDs struct {
	backend.Backend
	n int
}

func (s *newIDs) ListMultipartUploads(ctx context.Context, o backend.ListUploadsOptions) (backend.UploadPage, error) {
	page, err := s.Backend.ListMultipartUploads(ctx, o)
	for i := range page.Uploads {
		s.n++
		page.Uploads[i].ID += fmt.Sprintf("#%d", s.n)
	}
	return page, err
}

func (s *newIDs) AbortMultipart(ctx context.Context, k key.Key, id string) error {
	id, _, _ = strings.Cut(id, "#")
	return s.Backend.AbortMultipart(ctx, k, id)
}

// denied refuses aborts under a prefix, as a bucket policy does.
type denied struct {
	backend.Backend
	prefix string
}

func (d denied) AbortMultipart(ctx context.Context, k key.Key, id string) error {
	if strings.HasPrefix(k.Raw(), d.prefix) {
		return &backend.Error{Op: "AbortMultipart", Kind: backend.ErrUnavailable}
	}
	return d.Backend.AbortMultipart(ctx, k, id)
}

// flaky fails every other abort.
type flaky struct {
	backend.Backend
	n int
}

func (f *flaky) AbortMultipart(ctx context.Context, k key.Key, id string) error {
	if f.n++; f.n%2 == 0 {
		return &backend.Error{Op: "AbortMultipart", Kind: backend.ErrUnavailable}
	}
	return f.Backend.AbortMultipart(ctx, k, id)
}

// TestSweepAlreadyGone: another replica was faster.
func TestSweepAlreadyGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		for i := range 10 {
			open(t, f, fmt.Sprint(i))
		}
		time.Sleep(49 * time.Hour)
		f.Fail("AbortMultipart", &backend.Error{Op: "AbortMultipart", Kind: backend.ErrNoSuchUpload})
		r := run(t, Store{"files", f})
		time.Sleep(firstWithin)
		if r.want(map[string]int{}); r.log.String()+r.audit.String() != "" || calls(f, "AbortMultipart") != 10 {
			t.Errorf("%d aborts, log %s, audit %s", calls(f, "AbortMultipart"), r.log.String(), r.audit.String())
		}
	})
}

// listed answers every listing with the same page.
type listed struct {
	*memfake.Fake
	page backend.UploadPage
	n    int
}

func (l *listed) ListMultipartUploads(context.Context, backend.ListUploadsOptions) (backend.UploadPage, error) {
	l.n++
	return l.page, nil
}

// TestSweepSkips: an upload with no date is not old, and one whose key RumbuFS
// cannot name is left to its owner.
func TestSweepSkips(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := time.Now().Add(-49 * time.Hour)
		l := &listed{Fake: memfake.New(), page: backend.UploadPage{Uploads: []backend.Upload{
			{Key: "undated", ID: "1"},
			{Key: "bad\x00key", ID: "2", Initiated: old},
			{Key: "bad\x00but young", ID: "3", Initiated: time.Now()},
			{Key: "from the future", ID: "4", Initiated: time.Now().Add(100 * time.Hour)},
		}}}
		r := run(t, Store{"files", l})
		time.Sleep(firstWithin)
		r.want(map[string]int{"files skipped": 2})
		if n := calls(l.Fake, "AbortMultipart"); n != 0 {
			t.Errorf("%d aborts", n)
		}
		if lg := lines(t, &r.log); len(lg) != 1 || lg[0]["skipped"] != 2.0 || lg[0]["level"] != "INFO" || strings.Contains(r.log.String(), "bad") {
			t.Errorf("log = %v", lg)
		}
	})
}

func TestSweepEndlessListing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &listed{Fake: memfake.New(), page: backend.UploadPage{Truncated: true, NextToken: "again"}}
		run(t, Store{"files", l})
		time.Sleep(firstWithin)
		synctest.Wait()
		if l.n != maxPages {
			t.Errorf("%d pages in one sweep", l.n)
		}
	})
}

func TestSweepEveryPage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := memfake.New()
		open(t, f, "z")
		time.Sleep(49 * time.Hour)
		for i := range 1000 { // the whole first page is young.
			open(t, f, fmt.Sprintf("%04d", i))
		}
		r := run(t, Store{"files", f})
		time.Sleep(firstWithin)
		r.want(map[string]int{"files aborted": 1})
	})
}

// panicky panics on its first listing.
type panicky struct {
	*memfake.Fake
	done bool
}

func (p *panicky) ListMultipartUploads(ctx context.Context, o backend.ListUploadsOptions) (backend.UploadPage, error) {
	if !p.done {
		p.done = true
		panic("value with a-secret-name")
	}
	return p.Fake.ListMultipartUploads(ctx, o)
}

// TestSweepPanic: a panic ends one sweep, not the process.
func TestSweepPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &panicky{Fake: memfake.New()}
		open(t, f, "a")
		time.Sleep(49 * time.Hour)
		r := run(t, Store{"files", f})
		time.Sleep(firstWithin)
		if l := lines(t, &r.log); len(l) != 1 || l[0]["level"] != "ERROR" || l[0]["store"] != "files" || l[0]["panic_type"] != "string" ||
			strings.Contains(r.log.String(), "secret") {
			t.Errorf("log = %v", l)
		}
		time.Sleep(time.Hour)
		r.want(map[string]int{"files aborted": 1})
	})
}
