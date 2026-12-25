package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func newID() string { return uuid.Must(uuid.NewV7()).String() }

func mustKey(t testing.TB, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testLimits() Limits {
	l := DefaultLimits()
	l.AcquireWait = 50 * time.Millisecond
	return l
}

func newSvc(l Limits, h Hooks) (*Service, *Budget) {
	b := NewBudget(l, h)
	return NewService(b, l, newID), b
}

// rec wraps a backend and records part sizes, and the ctx AbortMultipart saw.
type rec struct {
	backend.Backend
	mu       sync.Mutex
	sizes    map[int32]int64
	abortCtx context.Context
	abortDL  time.Time
	abortErr error
}

func (r *rec) UploadPart(ctx context.Context, k key.Key, id string, n int32, body io.ReadSeeker, size int64) (string, error) {
	r.mu.Lock()
	if r.sizes == nil {
		r.sizes = map[int32]int64{}
	}
	r.sizes[n] = size
	r.mu.Unlock()
	return r.Backend.UploadPart(ctx, k, id, n, body, size)
}

func (r *rec) AbortMultipart(ctx context.Context, k key.Key, id string) error {
	r.mu.Lock()
	r.abortCtx = ctx
	r.abortDL, _ = ctx.Deadline()
	r.abortErr = ctx.Err()
	r.mu.Unlock()
	return r.Backend.AbortMultipart(ctx, k, id)
}

func (r *rec) partSizes() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]int64, len(r.sizes))
	for n, s := range r.sizes {
		out[n-1] = s
	}
	return out
}

// patterned returns a deterministic body of n bytes and its SHA-256.
func patterned(n int64) (io.Reader, [32]byte) {
	var seed [32]byte
	seed[0] = 7
	data := make([]byte, n)
	_, _ = rand.NewChaCha8(seed).Read(data)
	return bytes.NewReader(data), sha256.Sum256(data)
}

func oneReader(r io.Reader) io.Reader { return struct{ io.Reader }{r} } // hide Len/Seek

func contains(calls []string, op string) bool {
	for _, c := range calls {
		if c == op {
			return true
		}
	}
	return false
}

func count(calls []string, op string) int {
	n := 0
	for _, c := range calls {
		if c == op {
			n++
		}
	}
	return n
}

func TestPutSmallUsesSinglePut(t *testing.T) {
	be := memfake.New()
	weighed := false
	s, b := newSvc(testLimits(), Hooks{InUse: func(int64) { weighed = true }})
	body := strings.Repeat("x", 1024)
	res, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "a/b.txt"), oneReader(strings.NewReader(body)), -1, "text/plain", access.WriteRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := be.Calls()
	if !contains(calls, "Put") || contains(calls, "CreateMultipart") {
		t.Fatalf("calls = %v", calls)
	}
	data, _, ok := be.Object("a/b.txt")
	if !ok || string(data) != body {
		t.Fatalf("object mismatch")
	}
	if res.Info.Size != 1024 {
		t.Errorf("size = %d", res.Info.Size)
	}
	if b.InUse() != 0 || weighed {
		t.Errorf("InUse = %d, budget touched = %v (a body inside the peek needs no weight)", b.InUse(), weighed)
	}
}

func TestPutKnownSizeZero(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	if _, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "empty"), strings.NewReader(""), 0, "", access.WriteRequest{}, nil); err != nil {
		t.Fatal(err)
	}
	data, _, ok := be.Object("empty")
	if !ok || len(data) != 0 || count(be.Calls(), "Put") != 1 {
		t.Fatalf("ok=%v len=%d calls=%v", ok, len(data), be.Calls())
	}
}

func TestPutUnknownLengthMultipart(t *testing.T) {
	be := &rec{Backend: memfake.New()}
	fake := be.Backend.(*memfake.Fake)
	s, b := newSvc(testLimits(), Hooks{})
	size := int64(20*mib + 1)
	body, sum := patterned(size)
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "big"), oneReader(body), -1, "application/octet-stream", access.WriteRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := be.partSizes()
	want := []int64{8 * mib, 8 * mib, 4*mib + 1}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("parts = %v, want %v", got, want)
	}
	data, _, _ := fake.Object("big")
	if sha256.Sum256(data) != sum {
		t.Fatal("sha mismatch")
	}
	if fake.OpenUploads() != 0 || b.InUse() != 0 {
		t.Errorf("open=%d inuse=%d", fake.OpenUploads(), b.InUse())
	}
}

func TestPutKnownLength17MiB(t *testing.T) {
	be := &rec{Backend: memfake.New()}
	fake := be.Backend.(*memfake.Fake)
	s, _ := newSvc(testLimits(), Hooks{})
	size := int64(17 * mib)
	body, sum := patterned(size)
	if _, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "k17"), body, size, "", access.WriteRequest{}, nil); err != nil {
		t.Fatal(err)
	}
	got := be.partSizes()
	if len(got) != 3 || got[0] != 8*mib || got[1] != 8*mib || got[2] != mib {
		t.Fatalf("parts = %v", got)
	}
	data, _, _ := fake.Object("k17")
	if sha256.Sum256(data) != sum {
		t.Fatal("sha mismatch")
	}
}

func TestPutKnownLengthEarlyEOF(t *testing.T) {
	be := memfake.New()
	s, b := newSvc(testLimits(), Hooks{})
	size := int64(12 * mib)
	body, _ := patterned(10 * mib)
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "short"), body, size, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBodyBroken) {
		t.Fatalf("err = %v", err)
	}
	if be.OpenUploads() != 0 || b.InUse() != 0 {
		t.Errorf("open=%d inuse=%d", be.OpenUploads(), b.InUse())
	}
	if _, _, ok := be.Object("short"); ok {
		t.Error("object exists")
	}
}

func TestPutStampsMetadata(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	res, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "m"), strings.NewReader("hi"), 2, "text/plain", access.WriteRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, meta, _ := be.Object("m")
	n := 0
	for name := range meta {
		if strings.HasPrefix(name, "rumbufs-") {
			n++
		}
	}
	if n != 3 || meta["rumbufs-visibility"] != "private" || meta["rumbufs-v"] != "1" {
		t.Fatalf("meta = %v", meta)
	}
	id, err := uuid.Parse(meta["rumbufs-id"])
	if err != nil || id.Version() != 7 || meta["rumbufs-id"] != id.String() {
		t.Fatalf("id = %q", meta["rumbufs-id"])
	}
	if res.Meta.ID != meta["rumbufs-id"] {
		t.Errorf("result id = %q", res.Meta.ID)
	}
	if res.Class != backend.ClassPII || res.Visibility != backend.Private {
		t.Errorf("effective = %v %v", res.Visibility, res.Class)
	}
}

func TestPutKeepsExistingExplicitClass(t *testing.T) {
	cases := []struct {
		name     string
		existing map[string]string
		want     string
	}{
		{"pii kept", map[string]string{"rumbufs-classification": "pii", "rumbufs-v": "1"}, "pii"},
		{"malformed gives sensitive", map[string]string{"rumbufs-classification": "PII", "rumbufs-v": "1"}, "sensitive"},
		{"v2 gives sensitive", map[string]string{"rumbufs-v": "2"}, "sensitive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			be := memfake.New()
			k := mustKey(t, "x")
			if _, err := be.Put(context.Background(), k, strings.NewReader("old"), 3, backend.PutOptions{Metadata: tc.existing}); err != nil {
				t.Fatal(err)
			}
			s, _ := newSvc(testLimits(), Hooks{})
			if _, err := s.Put(context.Background(), be, access.DefaultPolicy(), k, strings.NewReader("new"), 3, "", access.WriteRequest{}, nil); err != nil {
				t.Fatal(err)
			}
			_, meta, _ := be.Object("x")
			if meta["rumbufs-classification"] != tc.want {
				t.Errorf("class = %q, want %q", meta["rumbufs-classification"], tc.want)
			}
		})
	}
}

func TestPutRefusalsMakeNoWrite(t *testing.T) {
	cases := []struct {
		name string
		req  access.WriteRequest
		err  error
	}{
		{"public pii", access.WriteRequest{Visibility: backend.Public, VisibilitySet: true}, access.ErrPublicPIINeedsOpaqueKey},
		{"lower", access.WriteRequest{Class: backend.ClassNone}, access.ErrClassCannotBeLowered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			be := memfake.New()
			k := mustKey(t, "r")
			_, _ = be.Put(context.Background(), k, strings.NewReader("old"), 3, backend.PutOptions{Metadata: map[string]string{"rumbufs-classification": "pii", "rumbufs-v": "1"}})
			s, _ := newSvc(testLimits(), Hooks{})
			before := len(be.Calls())
			_, err := s.Put(context.Background(), be, access.DefaultPolicy(), k, strings.NewReader("new"), 3, "", tc.req, nil)
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v", err)
			}
			if got := be.Calls()[before:]; len(got) != 1 || got[0] != "Head" {
				t.Fatalf("calls after = %v", got)
			}
			data, _, _ := be.Object("r")
			if string(data) != "old" {
				t.Error("object overwritten")
			}
		})
	}
}

func TestPutHeadErrorFailsClosed(t *testing.T) {
	be := memfake.New()
	be.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable})
	s, _ := newSvc(testLimits(), Hooks{})
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "h"), strings.NewReader("x"), 1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if calls := be.Calls(); len(calls) != 1 {
		t.Fatalf("calls = %v", calls)
	}
}

// startBlocked starts an upload that parks in UploadPart. It returns once two
// parts are in flight (so 2 weights are held).
func startBlocked(t *testing.T, s *Service, be backend.Backend, fake *memfake.Fake, name string) (done chan error, cancel context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	body, _ := patterned(40 * mib)
	done = make(chan error, 1)
	go func() {
		_, err := s.Put(ctx, be, access.DefaultPolicy(), mustKey(t, name), oneReader(body), -1, "", access.WriteRequest{}, nil)
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for count(fake.Calls(), "UploadPart") < 2 {
		if time.Now().After(deadline) {
			t.Fatal("upload never reached two parts in flight")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return done, cancel
}

func TestBudgetExhausted(t *testing.T) {
	fake := memfake.New()
	release := fake.Block("UploadPart")
	l := testLimits()
	l.BudgetBytes = 16 * mib
	exhausted := 0
	var mu sync.Mutex
	s, b := newSvc(l, Hooks{Exhausted: func() { mu.Lock(); exhausted++; mu.Unlock() }})
	doneA, cancelA := startBlocked(t, s, fake, fake, "a")
	defer cancelA()
	if b.InUse() != 16*mib {
		t.Fatalf("InUse = %d", b.InUse())
	}
	body, _ := patterned(20 * mib)
	start := time.Now()
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "b"), oneReader(body), -1, "", access.WriteRequest{}, nil)
	el := time.Since(start)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("err = %v", err)
	}
	if el < 50*time.Millisecond || el > 500*time.Millisecond {
		t.Errorf("waited %v", el)
	}
	mu.Lock()
	if exhausted != 1 {
		t.Errorf("exhausted hook = %d", exhausted)
	}
	mu.Unlock()
	if b.InUse() != 16*mib {
		t.Errorf("InUse after B = %d", b.InUse())
	}
	release()
	if err := <-doneA; err != nil {
		t.Fatalf("A: %v", err)
	}
	if b.InUse() != 0 {
		t.Errorf("InUse after A = %d", b.InUse())
	}
}

func TestConcurrencyCap(t *testing.T) {
	fake := memfake.New()
	release := fake.Block("UploadPart")
	l := testLimits()
	l.MaxUploads = 1
	s, _ := newSvc(l, Hooks{})
	doneA, cancelA := startBlocked(t, s, fake, fake, "a")
	defer cancelA()
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "b"), strings.NewReader("small"), 5, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("err = %v", err)
	}
	release()
	if err := <-doneA; err != nil {
		t.Fatal(err)
	}
	// The slot is free again.
	if _, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "c"), strings.NewReader("small"), 5, "", access.WriteRequest{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCancelWhileWaitingReleasesNothing(t *testing.T) {
	fake := memfake.New()
	release := fake.Block("UploadPart")
	l := testLimits()
	l.BudgetBytes = 16 * mib
	l.AcquireWait = 5 * time.Second
	s, b := newSvc(l, Hooks{})
	doneA, cancelA := startBlocked(t, s, fake, fake, "a")
	defer cancelA()
	before := b.InUse()
	ctx, cancel := context.WithCancel(context.Background())
	res := make(chan error, 1)
	body, _ := patterned(20 * mib)
	go func() {
		_, err := s.Put(ctx, fake, access.DefaultPolicy(), mustKey(t, "b"), oneReader(body), -1, "", access.WriteRequest{}, nil)
		res <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-res:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("B did not return within 100ms of cancel")
	}
	if b.InUse() != before {
		t.Errorf("InUse = %d, want %d", b.InUse(), before)
	}
	release()
	if err := <-doneA; err != nil {
		t.Fatal(err)
	}
}

// trickle returns n bytes per Read, sleeping, and fails with
// os.ErrDeadlineExceeded once the deadline set through SetReadDeadline passes.
type trickle struct {
	mu sync.Mutex
	dl time.Time
}

func (t *trickle) SetReadDeadline(d time.Time) error {
	t.mu.Lock()
	t.dl = d
	t.mu.Unlock()
	return nil
}

func (t *trickle) Read(p []byte) (int, error) {
	time.Sleep(10 * time.Millisecond)
	t.mu.Lock()
	dl := t.dl
	t.mu.Unlock()
	if !dl.IsZero() && time.Now().After(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	return copy(p, "abcdefgh"), nil
}

func TestTrickleClientTimesOut(t *testing.T) {
	fake := memfake.New()
	l := testLimits()
	l.PartReadTimeout = 50 * time.Millisecond
	aborted := ""
	s, b := newSvc(l, Hooks{Aborted: func(r string) { aborted = r }})
	tr := &trickle{}
	// 64 KiB peek can't fill at 8 B per 10 ms, so the first part times out.
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "slow"), tr, -1, "", access.WriteRequest{}, tr)
	if !errors.Is(err, ErrClientTimeout) {
		t.Fatalf("err = %v", err)
	}
	if fake.OpenUploads() != 0 || b.InUse() != 0 {
		t.Errorf("open=%d inuse=%d", fake.OpenUploads(), b.InUse())
	}
	if aborted != "" {
		t.Errorf("no multipart started, aborted = %q", aborted)
	}
	tr.mu.Lock()
	cleared := tr.dl.IsZero()
	tr.mu.Unlock()
	if !cleared {
		t.Error("deadline not cleared on return")
	}
}

// failAfter yields n bytes then the error.
type failAfter struct {
	r   io.Reader
	err error
}

func (f *failAfter) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		return n, f.err
	}
	return n, err
}

func TestBrokenBodyAborts(t *testing.T) {
	fake := memfake.New()
	var reasons []string
	s, b := newSvc(testLimits(), Hooks{Aborted: func(r string) { reasons = append(reasons, r) }})
	data, _ := patterned(9 * mib)
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "broken"), &failAfter{r: data, err: errors.New("malformed chunk")}, -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBodyBroken) {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok := fake.Object("broken"); ok || fake.OpenUploads() != 0 || b.InUse() != 0 {
		t.Errorf("object/open/inuse wrong: %d %d", fake.OpenUploads(), b.InUse())
	}
	if len(reasons) != 1 || reasons[0] != "body_broken" {
		t.Errorf("reasons = %v", reasons)
	}
}

func TestTimeoutInSecondPartAbortsMultipart(t *testing.T) {
	fake := memfake.New()
	var reasons []string
	s, _ := newSvc(testLimits(), Hooks{Aborted: func(r string) { reasons = append(reasons, r) }})
	data, _ := patterned(9 * mib)
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "t2"), &failAfter{r: data, err: os.ErrDeadlineExceeded}, -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrClientTimeout) {
		t.Fatalf("err = %v", err)
	}
	if fake.OpenUploads() != 0 || len(reasons) != 1 || reasons[0] != "client_timeout" {
		t.Errorf("open=%d reasons=%v", fake.OpenUploads(), reasons)
	}
}

func TestUnknownLengthOverMaxParts(t *testing.T) {
	fake := memfake.New()
	l := testLimits()
	l.MaxParts = 2
	var reasons []string
	s, b := newSvc(l, Hooks{Aborted: func(r string) { reasons = append(reasons, r) }})
	body, _ := patterned(17 * mib)
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "toobig"), oneReader(body), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if fake.OpenUploads() != 0 || b.InUse() != 0 || !contains(fake.Calls(), "AbortMultipart") {
		t.Errorf("open=%d inuse=%d calls=%v", fake.OpenUploads(), b.InUse(), fake.Calls())
	}
	if len(reasons) != 1 || reasons[0] != "too_large" {
		t.Errorf("reasons = %v", reasons)
	}
}

func TestKnownLengthTooLargeNoBackendCall(t *testing.T) {
	fake := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "huge"), strings.NewReader(""), 10000*16*mib+1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if calls := fake.Calls(); len(calls) != 0 {
		t.Fatalf("calls = %v", calls)
	}
}

func TestAbortUsesFreshContext(t *testing.T) {
	fake := memfake.New()
	r := &rec{Backend: fake}
	s, _ := newSvc(testLimits(), Hooks{})
	ctx, cancel := context.WithCancel(context.Background())
	data, _ := patterned(9 * mib)
	// After 9 MiB the body cancels the request context and then breaks.
	body := &failAfter{r: data, err: io.ErrUnexpectedEOF}
	cb := &cancelOnEOF{failAfter: body, cancel: cancel}
	_, err := s.Put(ctx, r, access.DefaultPolicy(), mustKey(t, "c"), cb, -1, "", access.WriteRequest{}, nil)
	if err == nil {
		t.Fatal("want error")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.abortCtx == nil {
		t.Fatal("AbortMultipart not called")
	}
	if r.abortErr != nil {
		t.Errorf("abort ctx already done: %v", r.abortErr)
	}
	if r.abortDL.IsZero() || time.Until(r.abortDL) > 30*time.Second || time.Until(r.abortDL) < 20*time.Second {
		t.Errorf("abort deadline = %v", time.Until(r.abortDL))
	}
	if fake.OpenUploads() != 0 {
		t.Error("upload left open")
	}
}

type cancelOnEOF struct {
	*failAfter
	cancel context.CancelFunc
}

func (c *cancelOnEOF) Read(p []byte) (int, error) {
	n, err := c.failAfter.Read(p)
	if err != nil {
		c.cancel()
	}
	return n, err
}

func TestRequestCancelAbortsAsCanceled(t *testing.T) {
	fake := memfake.New()
	var reasons []string
	s, _ := newSvc(testLimits(), Hooks{Aborted: func(r string) { reasons = append(reasons, r) }})
	release := fake.Block("UploadPart")
	defer release()
	done, cancel := startBlocked(t, s, fake, fake, "cc")
	cancel()
	err := <-done
	if err == nil {
		t.Fatal("want error")
	}
	if fake.OpenUploads() != 0 || len(reasons) != 1 || reasons[0] != "canceled" {
		t.Errorf("open=%d reasons=%v err=%v", fake.OpenUploads(), reasons, err)
	}
}

func TestUploadPartFailureAborts(t *testing.T) {
	fake := memfake.New()
	boom := &backend.Error{Op: "UploadPart", Kind: backend.ErrUnavailable}
	fake.Fail("UploadPart", boom)
	var reasons []string
	s, b := newSvc(testLimits(), Hooks{Aborted: func(r string) { reasons = append(reasons, r) }})
	body, _ := patterned(30 * mib)
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "pf"), oneReader(body), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if fake.OpenUploads() != 0 || b.InUse() != 0 || len(reasons) != 1 || reasons[0] != "backend" {
		t.Errorf("open=%d inuse=%d reasons=%v", fake.OpenUploads(), b.InUse(), reasons)
	}
	if _, _, ok := fake.Object("pf"); ok {
		t.Error("object exists")
	}
}

func TestCompleteFailureAborts(t *testing.T) {
	fake := memfake.New()
	fake.Fail("CompleteMultipart", &backend.Error{Op: "CompleteMultipart", Kind: backend.ErrBackend})
	s, _ := newSvc(testLimits(), Hooks{})
	body, _ := patterned(9 * mib)
	_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "cf"), oneReader(body), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, backend.ErrBackend) || fake.OpenUploads() != 0 {
		t.Fatalf("err=%v open=%d", err, fake.OpenUploads())
	}
}

func TestAtMostTwoPartsInFlight(t *testing.T) {
	fake := memfake.New()
	release := fake.Block("UploadPart")
	s, b := newSvc(testLimits(), Hooks{})
	done, cancel := startBlocked(t, s, fake, fake, "two")
	time.Sleep(100 * time.Millisecond)
	if n := count(fake.Calls(), "UploadPart"); n != 2 {
		t.Errorf("UploadPart calls while blocked = %d, want 2", n)
	}
	if b.InUse() != 16*mib {
		t.Errorf("InUse = %d", b.InUse())
	}
	cancel()
	release()
	if err := <-done; err == nil {
		t.Error("want an error from the cancelled upload")
	}
}

// dlRec is a ReadDeadliner that records the last deadline set.
type dlRec struct {
	mu sync.Mutex
	dl time.Time
}

func (d *dlRec) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.dl = t
	d.mu.Unlock()
	return nil
}

func (d *dlRec) armed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.dl.IsZero()
}

// opHook wraps a backend and reports whether the deadline was armed when the
// final write call ran.
type opHook struct {
	backend.Backend
	d     *dlRec
	armed []bool
}

func (o *opHook) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, p backend.PutOptions) (backend.ObjectInfo, error) {
	o.armed = append(o.armed, o.d.armed())
	return o.Backend.Put(ctx, k, body, size, p)
}

func (o *opHook) CompleteMultipart(ctx context.Context, k key.Key, id string, parts []backend.CompletedPart, cond backend.WriteCondition) (backend.ObjectInfo, error) {
	o.armed = append(o.armed, o.d.armed())
	return o.Backend.CompleteMultipart(ctx, k, id, parts, cond)
}

func TestDeadlineDisarmedBeforeFinalBackendCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
	}{{"single put", 1024}, {"complete multipart", 9 * mib}} {
		t.Run(tc.name, func(t *testing.T) {
			d := &dlRec{}
			be := &opHook{Backend: memfake.New(), d: d}
			s, _ := newSvc(testLimits(), Hooks{})
			body, _ := patterned(tc.size)
			if _, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "dl"), oneReader(body), -1, "", access.WriteRequest{}, d); err != nil {
				t.Fatal(err)
			}
			if len(be.armed) != 1 || be.armed[0] {
				t.Fatalf("deadline armed during final call: %v", be.armed)
			}
		})
	}
}

func TestKnownLengthEOFAtPeekBoundaryIsBroken(t *testing.T) {
	be := memfake.New()
	s, b := newSvc(testLimits(), Hooks{})
	body, _ := patterned(peekSize)
	r := iotest.DataErrReader(oneReader(body)) // last data arrives together with io.EOF
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "trunc"), r, 100<<10, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBodyBroken) {
		t.Fatalf("err = %v", err)
	}
	if contains(be.Calls(), "Put") || b.InUse() != 0 {
		t.Errorf("calls=%v inuse=%d", be.Calls(), b.InUse())
	}
	if _, _, ok := be.Object("trunc"); ok {
		t.Error("truncated object stored")
	}
}

func TestKnownLengthEOFWithDataAbortsMultipart(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	body, _ := patterned(9 * mib)
	r := iotest.DataErrReader(oneReader(body))
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "trunc2"), r, 20*mib, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBodyBroken) || be.OpenUploads() != 0 {
		t.Fatalf("err=%v open=%d", err, be.OpenUploads())
	}
	if _, _, ok := be.Object("trunc2"); ok {
		t.Error("truncated object stored")
	}
}

// stall blocks in Read until released, delivering nothing.
type stall struct{ ch chan struct{} }

func (s stall) Read([]byte) (int, error) { <-s.ch; return 0, io.EOF }

func TestIdleUploadHoldsNoSlot(t *testing.T) {
	fake := memfake.New()
	l := testLimits()
	l.MaxUploads = 1
	var mu sync.Mutex
	maxSlots := 0
	s, _ := newSvc(l, Hooks{InFlight: func(n int) { mu.Lock(); maxSlots = max(maxSlots, n); mu.Unlock() }})
	st := stall{ch: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "idle"), st, -1, "", access.WriteRequest{}, nil)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "other"), strings.NewReader("x"), 1, "", access.WriteRequest{}, nil); err != nil {
		t.Fatalf("other upload refused while A is idle: %v", err)
	}
	close(st.ch)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if maxSlots != 1 {
		t.Errorf("max slots = %d", maxSlots)
	}
}

func TestAbortFailedHook(t *testing.T) {
	fake := memfake.New()
	fake.Fail("UploadPart", &backend.Error{Op: "UploadPart", Kind: backend.ErrBackend})
	fake.Fail("AbortMultipart", &backend.Error{Op: "AbortMultipart", Kind: backend.ErrUnavailable})
	var got error
	s, _ := newSvc(testLimits(), Hooks{AbortFailed: func(err error) { got = err }})
	body, _ := patterned(9 * mib)
	if _, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "af"), oneReader(body), -1, "", access.WriteRequest{}, nil); !errors.Is(err, backend.ErrBackend) {
		t.Fatalf("err = %v", err)
	}
	if !errors.Is(got, backend.ErrUnavailable) {
		t.Errorf("AbortFailed got %v", got)
	}
}

func TestKnownLengthEOFAtFirstPartBoundaryIsBroken(t *testing.T) {
	be := memfake.New()
	s, b := newSvc(testLimits(), Hooks{})
	body, _ := patterned(8 * mib) // exactly one part, then EOF with the last data
	r := iotest.DataErrReader(oneReader(body))
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "b1"), r, 20*mib, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBodyBroken) {
		t.Fatalf("err = %v", err)
	}
	if contains(be.Calls(), "Put") || b.InUse() != 0 {
		t.Errorf("calls=%v inuse=%d", be.Calls(), b.InUse())
	}
	if _, _, ok := be.Object("b1"); ok {
		t.Error("truncated object stored")
	}
}

func TestKnownLengthEOFAtLaterPartBoundaryAborts(t *testing.T) {
	be := memfake.New()
	s, b := newSvc(testLimits(), Hooks{})
	body, _ := patterned(16 * mib)
	r := iotest.DataErrReader(oneReader(body))
	_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, "b2"), r, 20*mib, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrBodyBroken) {
		t.Fatalf("err = %v", err)
	}
	if be.OpenUploads() != 0 || contains(be.Calls(), "CompleteMultipart") || b.InUse() != 0 {
		t.Errorf("open=%d calls=%v inuse=%d", be.OpenUploads(), be.Calls(), b.InUse())
	}
	if _, _, ok := be.Object("b2"); ok {
		t.Error("truncated object stored")
	}
}

// Waiting for budget must not be charged to the client's read deadline.
func TestAcquireWaitNotChargedToReadDeadline(t *testing.T) {
	fake := memfake.New()
	l := testLimits()
	l.BudgetBytes = 16 * mib
	l.AcquireWait = 2 * time.Second
	l.PartReadTimeout = 300 * time.Millisecond
	s, _ := newSvc(l, Hooks{})
	release := fake.Block("UploadPart")
	doneA, cancelA := startBlocked(t, s, fake, fake, "a")
	defer cancelA()
	go func() { time.Sleep(600 * time.Millisecond); release() }() // B waits longer than its read timeout
	d := &dlRec{}
	body, _ := patterned(20 * mib)
	rd := &expiring{Reader: oneReader(body), dlRec: d}
	if _, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "b"), rd, -1, "", access.WriteRequest{}, rd); err != nil {
		t.Fatalf("B: %v", err)
	}
	if err := <-doneA; err != nil {
		t.Fatalf("A: %v", err)
	}
}

// expiring fails reads with os.ErrDeadlineExceeded once the armed deadline passed.
type expiring struct {
	io.Reader
	*dlRec
}

func (e *expiring) Read(p []byte) (int, error) {
	e.mu.Lock()
	dl := e.dl
	e.mu.Unlock()
	if !dl.IsZero() && time.Now().After(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	return e.Reader.Read(p)
}

// panicBackend panics in UploadPart.
type panicBackend struct{ backend.Backend }

func (panicBackend) UploadPart(context.Context, key.Key, string, int32, io.ReadSeeker, int64) (string, error) {
	panic("boom")
}

func TestUploadPartPanicBecomesError(t *testing.T) {
	fake := memfake.New()
	s, b := newSvc(testLimits(), Hooks{})
	body, _ := patterned(20*mib + 1)
	_, err := s.Put(context.Background(), panicBackend{fake}, access.DefaultPolicy(), mustKey(t, "big"), oneReader(body), -1, "application/octet-stream", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrWorkerPanic) {
		t.Fatalf("err = %v, want ErrWorkerPanic", err)
	}
	if fake.OpenUploads() != 0 || b.InUse() != 0 {
		t.Errorf("open=%d inuse=%d", fake.OpenUploads(), b.InUse())
	}
}

func TestPutGeneratedSkipsHead(t *testing.T) {
	fake := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	res, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "gen"), strings.NewReader("hi"), 2, "", access.WriteRequest{Generated: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if contains(fake.Calls(), "Head") {
		t.Errorf("Head called: %v", fake.Calls())
	}
	if !res.Meta.KeyGenerated {
		t.Error("KeyGenerated not set")
	}
	_, meta, _ := fake.Object("gen")
	if meta["rumbufs-key"] != "generated" {
		t.Errorf("metadata = %v", meta)
	}
}

func TestClientGoneMidBody(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"unexpected eof", io.ErrUnexpectedEOF, ErrClientGone},
		{"reset", syscall.ECONNRESET, ErrClientGone},
		{"closed", net.ErrClosed, ErrClientGone},
		{"malformed chunk", errors.New("malformed chunked encoding"), ErrBodyBroken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := memfake.New()
			s, _ := newSvc(testLimits(), Hooks{})
			data, _ := patterned(1 * mib)
			_, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "gone"), &failAfter{r: data, err: tc.err}, -1, "", access.WriteRequest{}, nil)
			if !errors.Is(err, tc.want) || (errors.Is(tc.want, ErrClientGone) && errors.Is(err, ErrBodyBroken)) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if _, _, ok := fake.Object("gone"); ok || fake.OpenUploads() != 0 {
				t.Error("object or open upload left behind")
			}
		})
	}
}

// signalBE reports every UploadPart call on ch before it runs.
type signalBE struct {
	backend.Backend
	ch chan struct{}
}

func (b *signalBE) UploadPart(ctx context.Context, k key.Key, id string, n int32, body io.ReadSeeker, size int64) (string, error) {
	b.ch <- struct{}{}
	return b.Backend.UploadPart(ctx, k, id, n, body, size)
}

// gated yields first, then waits for gate before yielding rest.
type gated struct {
	first io.Reader
	rest  io.Reader
	gate  chan struct{}
}

func (g *gated) Read(p []byte) (int, error) {
	n, err := g.first.Read(p)
	if err == io.EOF {
		<-g.gate
		return g.rest.Read(p)
	}
	return n, err
}

func TestNoHoldAndWaitAtSaturation(t *testing.T) {
	fake := memfake.New()
	release := fake.Block("UploadPart")
	be := &signalBE{Backend: fake, ch: make(chan struct{}, 16)}
	l := testLimits()
	l.BudgetBytes = 16 * mib
	var exhausted atomic.Int32
	s, b := newSvc(l, Hooks{Exhausted: func() { exhausted.Add(1) }})

	gate := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"a", "b"} {
		first, _ := patterned(8 * mib)
		rest, _ := patterned(16 * mib)
		body := &gated{first: first, rest: rest, gate: gate}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Put(context.Background(), be, access.DefaultPolicy(), mustKey(t, name), oneReader(body), -1, "", access.WriteRequest{}, nil)
			errs <- err
		}()
	}
	<-be.ch // both uploads hold one part, blocked in UploadPart
	<-be.ch
	close(gate)
	release()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := exhausted.Load(); n != 0 {
		t.Errorf("Exhausted called %d times", n)
	}
	if b.InUse() != 0 {
		t.Errorf("InUse = %d", b.InUse())
	}
}

type failingDeadliner struct{}

func (failingDeadliner) SetReadDeadline(time.Time) error { return errors.New("no deadlines") }

func TestReadDeadlineErrorLoggedOnce(t *testing.T) {
	var calls atomic.Int32
	s, _ := newSvc(testLimits(), Hooks{ReadDeadlineFailed: func(error) { calls.Add(1) }})
	for _, name := range []string{"x", "y"} {
		if _, err := s.Put(context.Background(), memfake.New(), access.DefaultPolicy(), mustKey(t, name), strings.NewReader("data"), 4, "", access.WriteRequest{}, failingDeadliner{}); err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("ReadDeadlineFailed called %d times, want 1", n)
	}
}

func TestPutUnverifiedIsSuccess(t *testing.T) {
	for _, tc := range []struct {
		name, op string
		size     int64
	}{{"single put", "Put", 1024}, {"multipart complete", "CompleteMultipart", 9 * mib}} {
		t.Run(tc.name, func(t *testing.T) {
			fake := memfake.New()
			fake.Unverified(tc.op, true)
			var ops []string
			s, _ := newSvc(testLimits(), Hooks{PostWriteUnverified: func(_ context.Context, op string) { ops = append(ops, op) }})
			body, _ := patterned(tc.size)
			res, err := s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "unv"), oneReader(body), -1, "", access.WriteRequest{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Info.Size != tc.size || res.Info.ETag == "" || res.Info.LastModified.IsZero() {
				t.Errorf("info = %+v", res.Info)
			}
			if len(ops) != 1 || ops[0] != tc.op {
				t.Errorf("hook ops = %v", ops)
			}
			if contains(fake.Calls(), "AbortMultipart") {
				t.Error("AbortMultipart called")
			}
			if _, _, ok := fake.Object("unv"); !ok {
				t.Error("object missing")
			}
		})
	}
}

func rulePolicy(t *testing.T, rules ...access.Rule) *access.Policy {
	t.Helper()
	p, _, err := access.NewPolicy(access.DefaultAuto, rules)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPutStampsRuleClass(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	pol := rulePolicy(t, access.Rule{Match: "kyc/**", Class: backend.ClassSensitive})
	res, err := s.Put(context.Background(), be, pol, mustKey(t, "kyc/a"), strings.NewReader("x"), 1, "", access.WriteRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, meta, _ := be.Object("kyc/a")
	if meta["rumbufs-classification"] != "sensitive" || res.Class != backend.ClassSensitive {
		t.Errorf("meta = %v, class = %v", meta, res.Class)
	}
}

func TestPutMaxBytesChunkedAborts(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	pol := rulePolicy(t, access.Rule{Match: "**", MaxBytes: 6 * mib})
	body := bytes.Repeat([]byte("a"), 12*mib)
	_, err := s.Put(context.Background(), be, pol, mustKey(t, "big"), oneReader(bytes.NewReader(body)), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, access.ErrAboveMaxBytes) {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok := be.Object("big"); ok {
		t.Error("an object was stored")
	}
	if n := be.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
}

func TestPutMaxBytesSmallBody(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	pol := rulePolicy(t, access.Rule{Match: "**", MaxBytes: 3})
	_, err := s.Put(context.Background(), be, pol, mustKey(t, "s"), oneReader(strings.NewReader("abcd")), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, access.ErrAboveMaxBytes) {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok := be.Object("s"); ok {
		t.Error("an object was stored")
	}
	if _, err := s.Put(context.Background(), be, pol, mustKey(t, "s"), oneReader(strings.NewReader("abc")), -1, "", access.WriteRequest{}, nil); err != nil {
		t.Errorf("a body at the limit: %v", err)
	}
}

func TestPutMaxBytesAbortsOpenMultipart(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	pol := rulePolicy(t, access.Rule{Match: "**", MaxBytes: 10 * mib})
	body := bytes.Repeat([]byte("a"), 14*mib)
	_, err := s.Put(context.Background(), be, pol, mustKey(t, "big"), oneReader(bytes.NewReader(body)), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, access.ErrAboveMaxBytes) {
		t.Fatalf("err = %v", err)
	}
	calls := be.Calls()
	if count(calls, "CreateMultipart") != 1 || count(calls, "UploadPart") < 1 {
		t.Fatalf("the multipart upload was never opened: %v", calls)
	}
	if count(calls, "AbortMultipart") != 1 {
		t.Errorf("calls = %v, want one AbortMultipart", calls)
	}
	if n := be.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
	if _, _, ok := be.Object("big"); ok {
		t.Error("an object was stored")
	}
}

// condRec wraps a backend. After Head it runs race (if set), which writes the
// key as a competing writer would. It records the conditions it was sent.
type condRec struct {
	backend.Backend
	mu       sync.Mutex
	race     func()
	putConds []backend.WriteCondition
	cmpConds []backend.WriteCondition
	// lostResponse makes Put and CompleteMultipart store the object, then
	// report a failed precondition, as a retried write does.
	lostResponse bool
	// lostUpload makes CompleteMultipart answer ErrNoSuchUpload, after it joined
	// the parts when lostResponse is set, as a retry does. headErr then fails
	// every later Head.
	lostUpload bool
	headErr    error
	// notFoundOnIfMatch makes a Put that carries IfMatch answer ErrNotFound,
	// as S3 may when the key was deleted in the race window.
	notFoundOnIfMatch bool
}

func (c *condRec) Head(ctx context.Context, k key.Key, cd backend.Conditions) (backend.ObjectInfo, error) {
	c.mu.Lock()
	written := len(c.putConds)+len(c.cmpConds) > 0
	c.mu.Unlock()
	if written && c.headErr != nil {
		return backend.ObjectInfo{}, c.headErr
	}
	info, err := c.Backend.Head(ctx, k, cd)
	if c.race != nil {
		c.race()
	}
	return info, err
}

func (c *condRec) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o backend.PutOptions) (backend.ObjectInfo, error) {
	c.mu.Lock()
	c.putConds = append(c.putConds, o.Cond)
	c.mu.Unlock()
	if c.notFoundOnIfMatch && o.Cond.IfMatch != "" {
		return backend.ObjectInfo{}, &backend.Error{Op: "Put", Kind: backend.ErrNotFound}
	}
	if c.lostResponse {
		oo := o
		oo.Cond = backend.WriteCondition{}
		if _, err := c.Backend.Put(ctx, k, body, size, oo); err != nil {
			return backend.ObjectInfo{}, err
		}
		return backend.ObjectInfo{}, &backend.Error{Op: "Put", Kind: backend.ErrPreconditionFailed}
	}
	return c.Backend.Put(ctx, k, body, size, o)
}

func (c *condRec) CompleteMultipart(ctx context.Context, k key.Key, id string, parts []backend.CompletedPart, cond backend.WriteCondition) (backend.ObjectInfo, error) {
	c.mu.Lock()
	c.cmpConds = append(c.cmpConds, cond)
	c.mu.Unlock()
	if c.lostResponse {
		if _, err := c.Backend.CompleteMultipart(ctx, k, id, parts, backend.WriteCondition{}); err != nil {
			return backend.ObjectInfo{}, err
		}
		if !c.lostUpload {
			return backend.ObjectInfo{}, &backend.Error{Op: "CompleteMultipart", Kind: backend.ErrPreconditionFailed}
		}
	}
	if c.lostUpload {
		return backend.ObjectInfo{}, &backend.Error{Op: "CompleteMultipart", Kind: backend.ErrNoSuchUpload}
	}
	return c.Backend.CompleteMultipart(ctx, k, id, parts, cond)
}

func racer(t *testing.T, fake *memfake.Fake, name, body string) func() {
	return func() {
		_, err := fake.Put(context.Background(), mustKey(t, name), strings.NewReader(body), int64(len(body)), backend.PutOptions{})
		if err != nil {
			t.Error(err)
		}
	}
}

func TestPutConditionalSinglePart(t *testing.T) {
	// The key is absent at HEAD, so the Put sends If-None-Match: *. A racer
	// creates it in between.
	fake := memfake.New()
	cr := &condRec{Backend: fake}
	cr.race = racer(t, fake, "race1", "racer")
	s, _ := newSvc(testLimits(), Hooks{})
	_, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "race1"), strings.NewReader("mine"), 4, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("err = %v, want ErrWriteConflict", err)
	}
	if got, _, _ := fake.Object("race1"); string(got) != "racer" {
		t.Errorf("object = %q, want the racer's", got)
	}
	if len(cr.putConds) != 1 || !cr.putConds[0].IfNoneMatch {
		t.Errorf("conds = %+v", cr.putConds)
	}

	// The key exists at HEAD, so the Put sends If-Match with its ETag.
	fake.PutRaw("race2", []byte("old"), nil)
	cr2 := &condRec{Backend: fake}
	cr2.race = racer(t, fake, "race2", "newer")
	_, err = s.Put(context.Background(), cr2, access.DefaultPolicy(), mustKey(t, "race2"), strings.NewReader("mine"), 4, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("err = %v, want ErrWriteConflict", err)
	}
	if got, _, _ := fake.Object("race2"); string(got) != "newer" {
		t.Errorf("object = %q", got)
	}
	if len(cr2.putConds) != 1 || cr2.putConds[0].IfMatch == "" || cr2.putConds[0].IfNoneMatch {
		t.Errorf("conds = %+v", cr2.putConds)
	}
}

func TestPutIfMatchNotFoundIsWriteConflict(t *testing.T) {
	fake := memfake.New()
	fake.PutRaw("gone", []byte("old"), nil)
	cr := &condRec{Backend: fake, notFoundOnIfMatch: true}
	s, _ := newSvc(testLimits(), Hooks{})
	_, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "gone"), strings.NewReader("mine"), 4, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrWriteConflict) || errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v, want ErrWriteConflict", err)
	}
	if got, _, _ := fake.Object("gone"); string(got) != "old" {
		t.Errorf("object = %q, want the old one", got)
	}
	if len(cr.putConds) != 1 || cr.putConds[0].IfMatch == "" {
		t.Errorf("conds = %+v", cr.putConds)
	}
}

func TestPutConditionalNoRaceSucceeds(t *testing.T) {
	fake := memfake.New()
	cr := &condRec{Backend: fake}
	s, _ := newSvc(testLimits(), Hooks{})
	for i := 0; i < 2; i++ { // create, then overwrite
		if _, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "plain"), strings.NewReader("v"), 1, "", access.WriteRequest{}, nil); err != nil {
			t.Fatalf("put %d: %v", i, err)
		}
	}
	if !cr.putConds[0].IfNoneMatch || cr.putConds[1].IfMatch == "" {
		t.Errorf("conds = %+v", cr.putConds)
	}
}

func TestConditionalCompleteAbortsOnConflict(t *testing.T) {
	fake := memfake.New()
	cr := &condRec{Backend: fake}
	cr.race = racer(t, fake, "mp", "racer")
	s, _ := newSvc(testLimits(), Hooks{})
	body, _ := patterned(9 * mib)
	_, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "mp"), oneReader(body), -1, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("err = %v", err)
	}
	if len(cr.cmpConds) != 1 || !cr.cmpConds[0].IfNoneMatch {
		t.Errorf("complete conds = %+v", cr.cmpConds)
	}
	var ops []string
	for _, c := range fake.Calls() {
		switch c {
		case "CreateMultipart", "UploadPart", "AbortMultipart":
			if len(ops) == 0 || ops[len(ops)-1] != c {
				ops = append(ops, c)
			}
		}
	}
	if strings.Join(ops, ",") != "CreateMultipart,UploadPart,AbortMultipart" {
		t.Errorf("calls = %v", fake.Calls())
	}
	if fake.OpenUploads() != 0 {
		t.Errorf("open uploads = %d", fake.OpenUploads())
	}
	if got, _, _ := fake.Object("mp"); string(got) != "racer" {
		t.Errorf("object = %q", got)
	}
}

func TestPutNoConditionWithoutFlag(t *testing.T) {
	fake := memfake.NewWithCaps(backend.Capabilities{ListContinuation: true})
	cr := &condRec{Backend: fake}
	cr.race = racer(t, fake, "nf", "racer")
	s, _ := newSvc(testLimits(), Hooks{})
	if _, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "nf"), strings.NewReader("mine"), 4, "", access.WriteRequest{}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := fake.Object("nf"); string(got) != "mine" {
		t.Errorf("last writer should win, got %q", got)
	}
	cr.race = nil
	body, _ := patterned(9 * mib)
	if _, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "nf2"), oneReader(body), -1, "", access.WriteRequest{}, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range append(cr.putConds, cr.cmpConds...) {
		if !c.IsZero() {
			t.Errorf("condition sent: %+v", c)
		}
	}
	if len(cr.cmpConds) != 1 {
		t.Errorf("complete calls = %d", len(cr.cmpConds))
	}
}

func TestGeneratedKeySendsNoCondition(t *testing.T) {
	fake := memfake.New()
	cr := &condRec{Backend: fake}
	s, _ := newSvc(testLimits(), Hooks{})
	if _, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "g1"), strings.NewReader("hi"), 2, "", access.WriteRequest{Generated: true}, nil); err != nil {
		t.Fatal(err)
	}
	body, _ := patterned(9 * mib)
	if _, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "g2"), oneReader(body), -1, "", access.WriteRequest{Generated: true}, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range append(cr.putConds, cr.cmpConds...) {
		if !c.IsZero() {
			t.Errorf("condition sent: %+v", c)
		}
	}
}

func TestRetriedConditionalWriteIsOurs(t *testing.T) {
	for _, size := range []int64{4, 9 * mib} {
		fake := memfake.New()
		cr := &condRec{Backend: fake, lostResponse: true}
		s, _ := newSvc(testLimits(), Hooks{})
		var body io.Reader = strings.NewReader("mine")
		if size > 4 {
			body, _ = patterned(size)
			body = oneReader(body)
			size = -1
		}
		res, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "ours"), body, size, "", access.WriteRequest{}, nil)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if res.Info.ETag == "" {
			t.Errorf("size %d: no info from the HEAD", size)
		}
		if fake.OpenUploads() != 0 {
			t.Errorf("open uploads = %d", fake.OpenUploads())
		}
	}
}

// TestLostCompleteIsOurs: a Complete that landed but lost its answer finds no
// upload on the retry. The stored object tells, also on a store with no
// conditional writes.
func TestLostCompleteIsOurs(t *testing.T) {
	put := func(cr *condRec) (PutResult, error) {
		s, _ := newSvc(testLimits(), Hooks{})
		body, _ := patterned(9 * mib)
		return s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "a"), body, 9*mib, "", access.WriteRequest{}, nil)
	}
	boom := &backend.Error{Op: "Head", Kind: backend.ErrThrottled}
	for _, conditional := range []bool{true, false} {
		caps := memfake.New().Capabilities()
		caps.ConditionalPut = conditional

		fake := memfake.NewWithCaps(caps)
		res, err := put(&condRec{Backend: fake, lostResponse: true, lostUpload: true})
		if err != nil || res.Info.Size != 9*mib {
			t.Errorf("conditional %v: %+v, %v", conditional, res.Info, err)
		}

		// The upload is really gone, and an older object is still at the key.
		fake = memfake.NewWithCaps(caps)
		fake.PutRaw("a", []byte("old"), map[string]string{"rumbufs-id": "older"})
		if _, err := put(&condRec{Backend: fake, lostUpload: true}); !errors.Is(err, backend.ErrNoSuchUpload) {
			t.Errorf("conditional %v, vanished upload: %v", conditional, err)
		}
		if _, err := put(&condRec{Backend: memfake.NewWithCaps(caps), lostUpload: true, headErr: boom}); !errors.Is(err, backend.ErrThrottled) {
			t.Errorf("conditional %v, no look at the object: %v", conditional, err)
		}
	}
	// A store that was sent no condition cannot have refused one: the odd answer
	// is passed on, not called a conflict.
	caps := memfake.New().Capabilities()
	caps.ConditionalPut = false
	if _, err := put(&condRec{Backend: memfake.NewWithCaps(caps), lostResponse: true}); !errors.Is(err, backend.ErrPreconditionFailed) || errors.Is(err, ErrWriteConflict) {
		t.Errorf("no condition sent: %v", err)
	}
	// A refused condition whose object cannot be read is that failure, not a
	// conflict.
	if _, err := put(&condRec{Backend: memfake.New(), lostResponse: true, headErr: boom}); !errors.Is(err, backend.ErrThrottled) {
		t.Errorf("failed look after a refused condition: %v", err)
	}
}

func TestPreconditionFailedWithForeignIDIsConflict(t *testing.T) {
	fake := memfake.New()
	fake.PutRaw("fx", []byte("theirs"), map[string]string{"rumbufs-id": "someone-else"})
	cr := &condRec{Backend: fake}
	s, _ := newSvc(testLimits(), Hooks{})
	cr.race = racer(t, fake, "fx", "x") // the racer's object has no rumbufs-id
	_, err := s.Put(context.Background(), cr, access.DefaultPolicy(), mustKey(t, "fx"), strings.NewReader("mine"), 4, "", access.WriteRequest{}, nil)
	if !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("err = %v", err)
	}
}

// putChecked uploads body to a generated key with c.
func putChecked(t *testing.T, s *Service, be backend.Backend, pol *access.Policy, body io.Reader, size int64, c Checks) (PutResult, error) {
	t.Helper()
	req := access.WriteRequest{Generated: true}
	return s.PutChecked(context.Background(), be, pol, mustKey(t, "in"), body, size, "", req, nil, c)
}

func TestPutCheckedSHA256(t *testing.T) {
	for _, tc := range []struct {
		name  string
		n     int64
		known bool
	}{
		{"empty, known", 0, true},
		{"empty, unknown", 0, false},
		{"small", 1000, true},
		{"small, unknown", 1000, false},
		{"one peek", peekSize, true},
		{"one part, unknown", 3 * mib, false},
		{"many parts", 20*mib + 7, true},
		{"many parts, unknown", 20*mib + 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be := memfake.New()
			s, _ := newSvc(testLimits(), Hooks{})
			body, want := patterned(tc.n)
			size := int64(-1)
			if tc.known {
				size = tc.n
			}
			res, err := putChecked(t, s, be, access.DefaultPolicy(), oneReader(body), size, Checks{})
			if err != nil {
				t.Fatal(err)
			}
			if data, _, ok := be.Object("in"); !ok || sha256.Sum256(data) != want {
				t.Error("the stored bytes are not the ones sent")
			}
			if res.SHA256 != want || res.Info.Size != tc.n {
				t.Errorf("sha256 matches %v, size %d", res.SHA256 == want, res.Info.Size)
			}
		})
	}
}

func TestPutCheckedMaxBytes(t *testing.T) {
	for _, tc := range []struct {
		name            string
		rule, max, n    int64
		known, tooLarge bool
	}{
		{"at the limit", 0, 5, 5, false, false},
		{"over, unknown length", 0, 5, 6, false, true},
		{"over, known length", 0, 5, 6, true, true},
		{"the rule is lower", 4, 5, 5, false, true},
		{"the check is lower", 9, 5, 6, false, true},
		{"over in a later part", 0, 10 * mib, 14 * mib, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be := memfake.New()
			s, b := newSvc(testLimits(), Hooks{})
			pol := access.DefaultPolicy()
			if tc.rule > 0 {
				pol = rulePolicy(t, access.Rule{Match: "**", MaxBytes: tc.rule})
			}
			body, _ := patterned(tc.n)
			size := int64(-1)
			if tc.known {
				size = tc.n
			}
			_, err := putChecked(t, s, be, pol, oneReader(body), size, Checks{MaxBytes: tc.max})
			if errors.Is(err, access.ErrAboveMaxBytes) != tc.tooLarge || (err != nil) != tc.tooLarge {
				t.Fatalf("err = %v, want too large: %v", err, tc.tooLarge)
			}
			if _, _, ok := be.Object("in"); ok == tc.tooLarge {
				t.Errorf("stored = %v", ok)
			}
			if be.OpenUploads() != 0 || b.InUse() != 0 {
				t.Errorf("open uploads %d, budget in use %d", be.OpenUploads(), b.InUse())
			}
		})
	}
}

// TestPutCheckedHead: the head is judged once, before the store hears of the
// upload, and a refusal comes back as it is.
func TestPutCheckedHead(t *testing.T) {
	refused := errors.New("refused")
	for _, n := range []int64{0, 10, 3 * mib, 20 * mib} {
		be := memfake.New()
		s, b := newSvc(testLimits(), Hooks{})
		data := bytes.Repeat([]byte("ab"), int(n/2))
		calls := 0
		var verdict error
		c := Checks{Head: func(h []byte) error {
			calls++
			if len(be.Calls()) != 0 {
				t.Errorf("%d bytes: the store was called before the check: %v", n, be.Calls())
			}
			if len(h) < int(min(n, 512)) || !bytes.HasPrefix(data, h) {
				t.Errorf("%d bytes: head of %d bytes is not the start of the body", n, len(h))
			}
			return verdict
		}}
		verdict = refused
		if _, err := putChecked(t, s, be, access.DefaultPolicy(), oneReader(bytes.NewReader(data)), -1, c); !errors.Is(err, refused) {
			t.Errorf("%d bytes: err = %v", n, err)
		}
		if len(be.Calls()) != 0 || b.InUse() != 0 {
			t.Errorf("%d bytes: a refused upload left calls %v, budget %d", n, be.Calls(), b.InUse())
		}
		verdict = nil
		if _, err := putChecked(t, s, be, access.DefaultPolicy(), oneReader(bytes.NewReader(data)), -1, c); err != nil {
			t.Errorf("%d bytes: %v", n, err)
		}
		if calls != 2 {
			t.Errorf("%d bytes: %d checks for 2 uploads", n, calls)
		}
	}
}

// TestPutCheckedHeadNotCalledOnBrokenBody: a body that fails first keeps its
// own error.
func TestPutCheckedHeadNotCalledOnBrokenBody(t *testing.T) {
	be := memfake.New()
	s, _ := newSvc(testLimits(), Hooks{})
	body := io.MultiReader(strings.NewReader("ab"), iotest.ErrReader(io.ErrUnexpectedEOF))
	_, err := putChecked(t, s, be, access.DefaultPolicy(), body, -1, Checks{Head: func([]byte) error {
		t.Error("the check ran on a broken body")
		return nil
	}})
	if !errors.Is(err, ErrClientGone) {
		t.Errorf("err = %v", err)
	}
}
