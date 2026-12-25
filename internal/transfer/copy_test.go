package transfer

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

var testHeaders = backend.ContentHeaders{
	ContentType:        "text/plain",
	CacheControl:       "max-age=60",
	ContentDisposition: "attachment; filename=x",
	ContentEncoding:    "gzip",
	ContentLanguage:    "en",
	Expires:            "Wed, 21 Oct 2026 07:28:00 GMT",
}

// seed stores data under k with the metadata and the six headers.
func seed(t *testing.T, f *memfake.Fake, k key.Key, data string, meta map[string]string, h backend.ContentHeaders) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.Put(ctx, k, bytes.NewReader([]byte(data)), int64(len(data)), backend.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Copy(ctx, k, k, backend.CopyOptions{Headers: h, Metadata: meta}); err != nil {
		t.Fatal(err)
	}
}

func headInfo(t *testing.T, f *memfake.Fake, k key.Key) backend.ObjectInfo {
	t.Helper()
	info, err := f.Head(context.Background(), k, backend.Conditions{})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func srcMeta(m backend.Meta, extra map[string]string) map[string]string {
	out := m.Encode()
	maps.Copy(out, extra)
	return out
}

// hooked wraps a backend with per-call hooks.
type hooked struct {
	backend.Backend
	mu        sync.Mutex
	headErr   func(k key.Key) error
	afterCopy func(n int)
	copies    []copyCall
}

type copyCall struct {
	src, dst key.Key
	opts     backend.CopyOptions
}

func (h *hooked) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if h.headErr != nil {
		if err := h.headErr(k); err != nil {
			return backend.ObjectInfo{}, err
		}
	}
	return h.Backend.Head(ctx, k, c)
}

func (h *hooked) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	h.mu.Lock()
	h.copies = append(h.copies, copyCall{src, dst, o})
	n := len(h.copies)
	h.mu.Unlock()
	info, err := h.Backend.Copy(ctx, src, dst, o)
	if h.afterCopy != nil {
		h.afterCopy(n)
	}
	return info, err
}

func TestCopyStampsDestination(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "a/src.txt"), mustKey(t, "b/dst.txt")
	srcID := newID()
	seed(t, f, src, "hello", srcMeta(backend.Meta{Class: backend.ClassPII, KeyGenerated: true, ID: srcID}, map[string]string{"x-team": "a"}), testHeaders)
	_, before, _ := f.Object("a/src.txt")
	svc, _ := newSvc(testLimits(), Hooks{})

	res, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst)
	if err != nil {
		t.Fatal(err)
	}
	data, meta, ok := f.Object("b/dst.txt")
	if !ok || string(data) != "hello" {
		t.Fatalf("destination = %q, %v", data, ok)
	}
	if meta["rumbufs-visibility"] != "private" || meta["rumbufs-classification"] != "pii" {
		t.Errorf("meta = %v", meta)
	}
	if _, has := meta["rumbufs-key"]; has {
		t.Error("rumbufs-key must not be copied")
	}
	id := meta["rumbufs-id"]
	if u, err := uuid.Parse(id); err != nil || u.Version() != 7 || id == srcID {
		t.Errorf("rumbufs-id = %q, want a new UUIDv7", id)
	}
	if meta["x-team"] != "a" {
		t.Errorf("x-team = %q", meta["x-team"])
	}
	if got := headInfo(t, f, dst).Headers(); got != testHeaders {
		t.Errorf("headers = %+v", got)
	}
	if _, after, _ := f.Object("a/src.txt"); !maps.Equal(before, after) {
		t.Errorf("source changed: %v -> %v", before, after)
	}
	if res.Class != backend.ClassPII || res.Visibility != backend.Private || res.Meta.ID != id {
		t.Errorf("result = %+v", res)
	}
	if res.Source.Size != 5 || res.SourceMeta.ID != srcID || !res.SourceMeta.KeyGenerated {
		t.Errorf("source result = %+v %+v", res.Source, res.SourceMeta)
	}
}

func TestCopyClassIsHigher(t *testing.T) {
	cases := []struct {
		name     string
		src, dst backend.Class
		dstThere bool
		want     string
	}{
		{"internal over sensitive", backend.ClassInternal, backend.ClassSensitive, true, "sensitive"},
		{"sensitive over none", backend.ClassSensitive, backend.ClassNone, true, "sensitive"},
		{"unset over none", backend.ClassUnset, backend.ClassNone, true, "none"},
		{"unset to absent", backend.ClassUnset, backend.ClassUnset, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := memfake.New()
			src, dst := mustKey(t, "s"), mustKey(t, "d")
			seed(t, f, src, "x", backend.Meta{Class: tc.src}.Encode(), testHeaders)
			if tc.dstThere {
				seed(t, f, dst, "old", backend.Meta{Class: tc.dst}.Encode(), testHeaders)
			}
			svc, _ := newSvc(testLimits(), Hooks{})
			if _, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst); err != nil {
				t.Fatal(err)
			}
			_, meta, _ := f.Object("d")
			got, has := meta["rumbufs-classification"]
			if got != tc.want || has != (tc.want != "") {
				t.Errorf("classification = %q (present %v), want %q", got, has, tc.want)
			}
		})
	}
}

func TestCopyFilenameRule(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "x", backend.Meta{Class: backend.ClassNone, Filename: "my file.txt"}.Encode(), testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst)
	if err != nil {
		t.Fatal(err)
	}
	_, meta, _ := f.Object("d")
	if got := backend.DecodeMeta(meta).Filename; got != "my file.txt" || res.Meta.Filename != got {
		t.Errorf("filename = %q, result %q", got, res.Meta.Filename)
	}

	seed(t, f, dst, "old", backend.Meta{Class: backend.ClassPII}.Encode(), testHeaders)
	if _, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst); err != nil {
		t.Fatal(err)
	}
	_, meta, _ = f.Object("d")
	if got := backend.DecodeMeta(meta).Filename; got != "" {
		t.Errorf("filename = %q, want it dropped by the pii destination", got)
	}
}

func TestMoveKeepsIDAndDeletesSource(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	id := newID()
	seed(t, f, src, "x", backend.Meta{ID: id}.Encode(), testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Move(context.Background(), f, access.DefaultPolicy(), src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := f.Object("s"); ok {
		t.Error("source still exists")
	}
	_, meta, ok := f.Object("d")
	if !ok || meta["rumbufs-id"] != id || res.Meta.ID != id {
		t.Errorf("destination id = %q, ok %v", meta["rumbufs-id"], ok)
	}
}

func TestMoveWithoutSourceIDStampsOne(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "x", map[string]string{"x-team": "a"}, testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	if _, err := svc.Move(context.Background(), f, access.DefaultPolicy(), src, dst); err != nil {
		t.Fatal(err)
	}
	_, meta, _ := f.Object("d")
	if u, err := uuid.Parse(meta["rumbufs-id"]); err != nil || u.Version() != 7 {
		t.Errorf("rumbufs-id = %q", meta["rumbufs-id"])
	}
}

func TestMoveSameKeyIsRefused(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "s")
	seed(t, f, k, "x", nil, testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	if _, err := svc.Move(context.Background(), f, access.DefaultPolicy(), k, k); !errors.Is(err, ErrSameKey) {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok := f.Object("s"); !ok {
		t.Fatal("the object must survive")
	}
}

func TestCopyMissingSource(t *testing.T) {
	f := memfake.New()
	svc, _ := newSvc(testLimits(), Hooks{})
	_, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), mustKey(t, "s"), mustKey(t, "d"))
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestCopyOverLimitRequiresIndex(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "12345678901", nil, testHeaders)
	l := testLimits()
	l.MaxSingleCopy = 10
	svc, _ := newSvc(l, Hooks{})
	if _, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst); !errors.Is(err, ErrRequiresIndex) {
		t.Fatalf("err = %v", err)
	}
	if n := count(f.Calls(), "Copy"); n != 1 { // only the seed's
		t.Errorf("Copy calls = %d, want only the seed's", n)
	}
}

func TestCopyStaleRetriesOnceThenConflict(t *testing.T) {
	stale := &backend.Error{Op: "Copy", Kind: backend.ErrPreconditionFailed}
	setup := func() (*memfake.Fake, *Service, key.Key, key.Key) {
		f := memfake.New()
		src, dst := mustKey(t, "s"), mustKey(t, "d")
		seed(t, f, src, "x", nil, testHeaders)
		svc, _ := newSvc(testLimits(), Hooks{})
		return f, svc, src, dst
	}
	t.Run("one 412 then success", func(t *testing.T) {
		f, svc, src, dst := setup()
		base := len(f.Calls())
		f.FailN("Copy", stale, 1)
		if _, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst); err != nil {
			t.Fatal(err)
		}
		want := []string{"Head", "Head", "Copy", "Head", "Head", "Copy"}
		if got := f.Calls()[base:]; !slices.Equal(got, want) {
			t.Errorf("calls = %v, want %v", got, want)
		}
	})
	t.Run("two 412 give conflict", func(t *testing.T) {
		f, svc, src, dst := setup()
		f.FailN("Copy", stale, 2)
		if _, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst); !errors.Is(err, ErrCopyConflict) {
			t.Fatalf("err = %v", err)
		}
		if _, _, ok := f.Object("d"); ok {
			t.Error("destination must not exist")
		}
	})
}

func TestCopyHeadCompareWithoutConditionalCopy(t *testing.T) {
	setup := func(t *testing.T, changes int) (*hooked, *Service, key.Key, key.Key, *memfake.Fake) {
		f := memfake.NewWithCaps(backend.Capabilities{ServerSideCopy: true, CopyReplaceMetadata: true})
		src, dst := mustKey(t, "s"), mustKey(t, "d")
		seed(t, f, src, "v0", nil, testHeaders)
		h := &hooked{Backend: f}
		h.afterCopy = func(n int) {
			if n <= changes {
				f.PutRaw("s", []byte("v"+strings.Repeat("x", n)), nil)
			}
		}
		svc, _ := newSvc(testLimits(), Hooks{})
		return h, svc, src, dst, f
	}
	t.Run("one change retries", func(t *testing.T) {
		h, svc, src, dst, f := setup(t, 1)
		if _, err := svc.Copy(context.Background(), h, access.DefaultPolicy(), src, dst); err != nil {
			t.Fatal(err)
		}
		if len(h.copies) != 2 || h.copies[0].opts.IfMatch != "" || h.copies[1].opts.IfMatch != "" {
			t.Errorf("copies = %+v, want 2 without IfMatch", h.copies)
		}
		if data, _, _ := f.Object("d"); string(data) != "vx" {
			t.Errorf("destination = %q, want the new source", data)
		}
	})
	t.Run("two changes give conflict", func(t *testing.T) {
		h, svc, src, dst, _ := setup(t, 2)
		if _, err := svc.Copy(context.Background(), h, access.DefaultPolicy(), src, dst); !errors.Is(err, ErrCopyConflict) {
			t.Fatalf("err = %v", err)
		}
		if len(h.copies) != 2 {
			t.Errorf("copies = %d, want 2", len(h.copies))
		}
	})
}

func TestCopyMetadataTooLarge(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "x", map[string]string{"x-big": strings.Repeat("a", 2000)}, testHeaders)
	base := count(f.Calls(), "Copy")
	svc, _ := newSvc(testLimits(), Hooks{})
	if _, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst); !errors.Is(err, ErrMetadataTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if count(f.Calls(), "Copy") != base {
		t.Error("Copy must not run")
	}
}

func TestCopyDestinationHeadErrorFailsClosed(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "x", nil, testHeaders)
	base := count(f.Calls(), "Copy")
	boom := &backend.Error{Op: "Head", Kind: backend.ErrUnavailable}
	h := &hooked{Backend: f, headErr: func(k key.Key) error {
		if k == dst {
			return boom
		}
		return nil
	}}
	svc, _ := newSvc(testLimits(), Hooks{})
	if _, err := svc.Copy(context.Background(), h, access.DefaultPolicy(), src, dst); !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if count(f.Calls(), "Copy") != base {
		t.Error("Copy must not run")
	}
}

func TestMoveDeleteFailsKeepsBoth(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "x", nil, testHeaders)
	f.Fail("Delete", &backend.Error{Op: "Delete", Kind: backend.ErrUnavailable})
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Move(context.Background(), f, access.DefaultPolicy(), src, dst)
	if !errors.Is(err, ErrSourceNotDeleted) || !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if res.Info.ETag == "" || res.Meta.ID == "" {
		t.Errorf("result must be returned: %+v", res)
	}
	for _, raw := range []string{"s", "d"} {
		if _, _, ok := f.Object(raw); !ok {
			t.Errorf("%s is missing", raw)
		}
	}
}

func TestCopyUnverifiedIsSuccess(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, src, "hello", nil, testHeaders)
	f.Unverified("Copy", true)
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if res.Info.Size != 5 || res.Info.ETag == "" || res.Info.LastModified.IsZero() {
		t.Errorf("info = %+v", res.Info)
	}
}

// TestUnverifiedCopyMovePatchFireHook: copy, move and PATCH treat an
// unverified copy like an unverified Put: success, a non-empty ETag, and the
// hook runs once with op Copy.
func TestUnverifiedCopyMovePatchFireHook(t *testing.T) {
	run := map[string]func(svc *Service, f *memfake.Fake, a, b key.Key) (backend.ObjectInfo, error){
		"copy": func(svc *Service, f *memfake.Fake, a, b key.Key) (backend.ObjectInfo, error) {
			r, err := svc.Copy(context.Background(), f, access.DefaultPolicy(), a, b)
			return r.Info, err
		},
		"move": func(svc *Service, f *memfake.Fake, a, b key.Key) (backend.ObjectInfo, error) {
			r, err := svc.Move(context.Background(), f, access.DefaultPolicy(), a, b)
			return r.Info, err
		},
		"patch": func(svc *Service, f *memfake.Fake, a, _ key.Key) (backend.ObjectInfo, error) {
			r, err := svc.PatchHeaders(context.Background(), f, access.DefaultPolicy(), a, HeaderPatch{CacheControl: ptr("no-cache")})
			return r.Info, err
		},
	}
	for name, fn := range run {
		t.Run(name, func(t *testing.T) {
			f := memfake.New()
			a, b := mustKey(t, "s"), mustKey(t, "d")
			seed(t, f, a, "hello", nil, testHeaders)
			f.Unverified("Copy", true)
			var ops []string
			svc, _ := newSvc(testLimits(), Hooks{PostWriteUnverified: func(_ context.Context, op string) { ops = append(ops, op) }})
			info, err := fn(svc, f, a, b)
			if err != nil {
				t.Fatal(err)
			}
			if info.ETag == "" || info.LastModified.IsZero() {
				t.Errorf("info = %+v", info)
			}
			if len(ops) != 1 || ops[0] != "Copy" {
				t.Errorf("hook ops = %v", ops)
			}
		})
	}
}

// bareUnverified answers a Copy with ErrUnverified and a zero info, as a
// driver that only fills the error would.
type bareUnverified struct{ backend.Backend }

func (b bareUnverified) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	info, err := b.Backend.Copy(ctx, src, dst, o)
	var be *backend.Error
	if errors.As(err, &be) {
		return backend.ObjectInfo{}, err
	}
	return info, err
}

func TestUnverifiedCopyFallsBackToErrorFields(t *testing.T) {
	f := memfake.New()
	a, b := mustKey(t, "s"), mustKey(t, "d")
	seed(t, f, a, "hello", nil, testHeaders)
	f.Unverified("Copy", true)
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Copy(context.Background(), bareUnverified{f}, access.DefaultPolicy(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	if res.Info.ETag == "" || res.Info.LastModified.IsZero() || res.Info.Size != 5 {
		t.Errorf("info = %+v", res.Info)
	}
}

func ptr(s string) *string { return &s }

func TestPatchHeadersMergesAndPreservesMeta(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "p")
	meta := map[string]string{"x-team": "a", "rumbufs-visibility": "private", "rumbufs-v": "1"}
	seed(t, f, k, "x", meta, testHeaders)
	h := &hooked{Backend: f}
	svc, _ := newSvc(testLimits(), Hooks{})
	etag := headInfo(t, f, k).ETag

	res, err := svc.PatchHeaders(context.Background(), h, access.DefaultPolicy(), k, HeaderPatch{CacheControl: ptr("no-cache"), ContentLanguage: ptr("")})
	if err != nil {
		t.Fatal(err)
	}
	want := testHeaders
	want.CacheControl, want.ContentLanguage = "no-cache", ""
	if got := headInfo(t, f, k).Headers(); got != want {
		t.Errorf("headers = %+v, want %+v", got, want)
	}
	_, after, _ := f.Object("p")
	if !maps.Equal(after, meta) {
		t.Errorf("metadata = %v, want %v", after, meta)
	}
	if _, has := after["rumbufs-id"]; has {
		t.Error("rumbufs-id must not be stamped")
	}
	if len(h.copies) != 1 || h.copies[0].src != k || h.copies[0].dst != k || h.copies[0].opts.IfMatch != etag {
		t.Errorf("copies = %+v", h.copies)
	}
	if res.Info.Size != 1 || res.Meta.ID != "" || res.Visibility != backend.Private || res.Class != backend.ClassPII {
		t.Errorf("result = %+v", res)
	}
}

func TestPatchExpiresRawPreserved(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "p")
	h := testHeaders
	h.Expires = "0"
	seed(t, f, k, "x", nil, h)
	svc, _ := newSvc(testLimits(), Hooks{})
	if _, err := svc.PatchHeaders(context.Background(), f, access.DefaultPolicy(), k, HeaderPatch{CacheControl: ptr("no-cache")}); err != nil {
		t.Fatal(err)
	}
	if got := headInfo(t, f, k).Expires; got != "0" {
		t.Errorf("Expires = %q, want 0", got)
	}
}

func TestPatchOverLimitRequiresIndex(t *testing.T) {
	f := memfake.New()
	k := mustKey(t, "p")
	seed(t, f, k, "12345678901", map[string]string{"rumbufs-id": "01a26acc-5f60-7000-be11-21e9f5053d8d"}, testHeaders)
	l := testLimits()
	l.MaxSingleCopy = 10
	svc, _ := newSvc(l, Hooks{})
	base := count(f.Calls(), "Copy")
	res, err := svc.PatchHeaders(context.Background(), f, access.DefaultPolicy(), k, HeaderPatch{})
	if !errors.Is(err, ErrRequiresIndex) {
		t.Fatalf("err = %v", err)
	}
	if _, meta, _ := f.Object("p"); res.Meta.ID == "" || res.Meta.ID != backend.DecodeMeta(meta).ID {
		t.Errorf("error result Meta.ID = %q", res.Meta.ID)
	}
	if count(f.Calls(), "Copy") != base {
		t.Error("Copy must not run")
	}
}

func TestPatchMissing(t *testing.T) {
	f := memfake.New()
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.PatchHeaders(context.Background(), f, access.DefaultPolicy(), mustKey(t, "p"), HeaderPatch{})
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if res.Meta.ID != "" {
		t.Errorf("a missing object gave Meta.ID %q", res.Meta.ID)
	}
}

func TestPatchStaleRetriesOnceThenConflict(t *testing.T) {
	stale := &backend.Error{Op: "Copy", Kind: backend.ErrPreconditionFailed}
	for _, n := range []int{1, 2} {
		f := memfake.New()
		k := mustKey(t, "p")
		seed(t, f, k, "x", map[string]string{"rumbufs-id": "01a26acc-5f60-7000-be11-21e9f5053d8d"}, testHeaders)
		f.FailN("Copy", stale, n)
		svc, _ := newSvc(testLimits(), Hooks{})
		res, err := svc.PatchHeaders(context.Background(), f, access.DefaultPolicy(), k, HeaderPatch{CacheControl: ptr("no-cache")})
		if (n == 1) != (err == nil) || (n == 2 && !errors.Is(err, ErrCopyConflict)) {
			t.Errorf("n=%d: err = %v", n, err)
		}
		if _, meta, _ := f.Object("p"); n == 2 && (res.Meta.ID == "" || res.Meta.ID != backend.DecodeMeta(meta).ID) {
			t.Errorf("conflict result Meta.ID = %q", res.Meta.ID)
		}
	}
}

func TestCopyCarriesRuleClass(t *testing.T) {
	f := memfake.New()
	src, dst := mustKey(t, "kyc/a"), mustKey(t, "public/a")
	seed(t, f, src, "hello", srcMeta(backend.Meta{ID: newID()}, nil), testHeaders)
	pol := rulePolicy(t, access.Rule{Match: "kyc/**", Class: backend.ClassSensitive})
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Copy(context.Background(), f, pol, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	_, meta, _ := f.Object("public/a")
	if meta["rumbufs-classification"] != "sensitive" || res.Class != backend.ClassSensitive {
		t.Errorf("meta = %v, class = %v", meta, res.Class)
	}
}

func TestCopyDestinationLimits(t *testing.T) {
	f := memfake.New()
	src := mustKey(t, "a")
	seed(t, f, src, "hello", srcMeta(backend.Meta{ID: newID()}, nil), testHeaders)
	svc, _ := newSvc(testLimits(), Hooks{})
	for _, tc := range []struct {
		name string
		rule access.Rule
		err  error
	}{
		{"max_bytes", access.Rule{Match: "small/**", MaxBytes: 2}, access.ErrAboveMaxBytes},
		{"allowed_types", access.Rule{Match: "small/**", AllowedTypes: []string{"image/png"}}, access.ErrTypeNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := rulePolicy(t, tc.rule)
			_, err := svc.Copy(context.Background(), f, pol, src, mustKey(t, "small/b"))
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v", err)
			}
			if _, _, ok := f.Object("small/b"); ok {
				t.Error("the destination was written")
			}
		})
	}
}

// sized reports another size than the object has.
type sized struct {
	backend.Backend
	size int64
}

func (s sized) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	info, err := s.Backend.Head(ctx, k, c)
	info.Size = s.size
	return info, err
}

// TestSingleCopyLimit: the limit S3 sets on one copy, 5 GiB, with the default
// limits. The object of exactly that size still goes through.
func TestSingleCopyLimit(t *testing.T) {
	const limit = 5 << 30
	for size, want := range map[int64]error{limit: nil, limit + 1: ErrRequiresIndex} {
		f := memfake.New()
		src, dst := mustKey(t, "s"), mustKey(t, "d")
		seed(t, f, src, "x", nil, testHeaders)
		svc, _ := newSvc(DefaultLimits(), Hooks{})
		ctx, be, pol := context.Background(), sized{f, size}, access.DefaultPolicy()
		_, err := svc.Copy(ctx, be, pol, src, dst)
		_, perr := svc.PatchHeaders(ctx, be, pol, src, HeaderPatch{CacheControl: ptr("no-cache")})
		if !errors.Is(err, want) || !errors.Is(perr, want) {
			t.Errorf("%d bytes: copy %v, patch %v, want %v", size, err, perr, want)
		}
	}
}

// TestPatchHeadCompareWithoutConditionalCopy: on a store without conditional
// copies a HEAD after the copy tells whether the object changed meanwhile.
func TestPatchHeadCompareWithoutConditionalCopy(t *testing.T) {
	for changes, want := range []error{nil, nil, ErrCopyConflict} {
		f := memfake.NewWithCaps(backend.Capabilities{ServerSideCopy: true, CopyReplaceMetadata: true})
		k := mustKey(t, "p")
		seed(t, f, k, "v0", nil, testHeaders)
		h := &hooked{Backend: f}
		h.afterCopy = func(n int) {
			if n <= changes {
				f.PutRaw("p", []byte("v"+strings.Repeat("x", n)), nil)
			}
		}
		svc, _ := newSvc(testLimits(), Hooks{})
		_, err := svc.PatchHeaders(context.Background(), h, access.DefaultPolicy(), k, HeaderPatch{CacheControl: ptr("no-cache")})
		if !errors.Is(err, want) || len(h.copies) != min(changes+1, 2) {
			t.Errorf("%d changes: %v after %d copies, want %v", changes, err, len(h.copies), want)
		}
	}
}
