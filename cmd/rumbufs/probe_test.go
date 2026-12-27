package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/config"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

func probeEnv(preset string) []string {
	return []string{
		"RUMBUFS_DEV=true",
		"RUMBUFS_STORES__FILES__PRESET=" + preset,
		"RUMBUFS_STORES__FILES__BUCKET=bkt",
		"RUMBUFS_STORES__FILES__REGION=eu-west-1",
		"RUMBUFS_STORES__FILES__ACCESS_KEY_ID=AKIDEXAMPLEVALUE",
		"RUMBUFS_STORES__FILES__SECRET_ACCESS_KEY=SECRETEXAMPLEVALUE",
	}
}

func runProbeCmd(t *testing.T, f *memfake.Fake, preset string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut syncBuf
	hooks := serveHooks{newBackend: func(string, config.Store) (backend.Backend, error) { return f, nil }}
	code = dispatch(context.Background(), append([]string{"probe"}, args...), probeEnv(preset), &out, &errOut, hooks)
	return code, out.String(), errOut.String()
}

// stored lists every raw key the fake holds.
func stored(t *testing.T, f *memfake.Fake) []string {
	t.Helper()
	p, err := key.ParsePrefix("")
	if err != nil {
		t.Fatal(err)
	}
	page, err := f.List(context.Background(), backend.ListOptions{Prefix: p})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, o := range page.Objects {
		out = append(out, o.Key)
	}
	return out
}

func TestProbeAllMatch(t *testing.T) {
	code, out, errOut := runProbeCmd(t, memfake.New().Serve(t), "aws", "files")
	if code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	want := "conditional_copy true true\nconditional_put true true\ncopy_replace_metadata true true\ndouble_slash true true\nleading_slash true true\nlist_continuation true true\npresign true true\nserver_side_copy true true\n"
	if out != want {
		t.Fatalf("stdout:\n%s\nwant:\n%s", out, want)
	}
	if errOut != "" {
		t.Fatalf("stderr %q", errOut)
	}
}

func TestProbeReportsDifference(t *testing.T) {
	f := memfake.New().Serve(t)
	f.IgnoreCopyIfMatch(true)
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitDifference {
		t.Fatalf("exit %d, want 3", code)
	}
	if !strings.Contains(out, "conditional_copy true false\n") {
		t.Fatalf("stdout %q", out)
	}
	if strings.Count(out, "\n") != 8 || !strings.Contains(out, "list_continuation true true\n") {
		t.Fatalf("stdout %q", out)
	}
	if errOut != "conditional_copy: precondition_ignored\n" {
		t.Fatalf("stderr %q", errOut)
	}
}

func TestProbeReportsIgnoredPutCondition(t *testing.T) {
	f := memfake.New().Serve(t)
	f.IgnorePutConditions(true)
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitDifference {
		t.Fatalf("exit %d, want 3", code)
	}
	if !strings.Contains(out, "conditional_put true false\n") || strings.Count(out, "\n") != 8 {
		t.Fatalf("stdout %q", out)
	}
	if errOut != "conditional_put: precondition_ignored\n" {
		t.Fatalf("stderr %q", errOut)
	}
	if left := stored(t, f); len(left) != 0 {
		t.Fatalf("%d objects left", len(left))
	}
}

// ignoresIfMatch honours If-None-Match only.
type ignoresIfMatch struct{ *memfake.Fake }

func (b ignoresIfMatch) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o backend.PutOptions) (backend.ObjectInfo, error) {
	o.Cond.IfMatch = ""
	return b.Fake.Put(ctx, k, body, size, o)
}

// TestProbeIfMatch: a store that honours only one of the two conditions would
// lose an update, so it does not get the flag.
func TestProbeIfMatch(t *testing.T) {
	r := &probeRun{be: ignoresIfMatch{memfake.New()}, prefix: "p/"}
	v, err := checkConditionalPut(context.Background(), r)
	if want, _ := fail("if_match_ignored"); err != nil || v != want {
		t.Errorf("verdict %+v, %v", v, err)
	}
	if v, err := checkConditionalPut(context.Background(), &probeRun{be: memfake.New(), prefix: "p/"}); err != nil || !v.ok {
		t.Errorf("a store that honours both: %+v, %v", v, err)
	}
}

// oneName reads names the way SeaweedFS does: "/", "//" and a backslash are one "/".
type oneName struct{ *memfake.Fake }

func (b oneName) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	seg := strings.FieldsFunc(k.Raw(), func(r rune) bool { return r == '/' || r == '\\' })
	k, err := key.Parse(strings.Join(seg, "/"))
	if err != nil {
		return backend.ObjectInfo{}, err
	}
	return b.Fake.Head(ctx, k, c)
}

// TestProbeSpellings: a store that reads another spelling as the same file does
// not get the flag, and the probe writes nothing under such a name.
func TestProbeSpellings(t *testing.T) {
	for name, check := range map[string]func(context.Context, *probeRun) (verdict, error){"leading": checkLeadingSlash, "double": checkDoubleSlash} {
		f := memfake.New()
		if v, err := check(context.Background(), &probeRun{be: f, prefix: "p/"}); err != nil || !v.ok {
			t.Errorf("%s: a store that keeps names apart: %+v, %v", name, v, err)
		}
		if got := stored(t, f); len(got) != 1 || got[0] != "p/names/a/b" {
			t.Errorf("%s: wrote %q", name, got)
		}
		v, err := check(context.Background(), &probeRun{be: oneName{memfake.New()}, prefix: "p/"})
		if want, _ := fail("same_object"); err != nil || v != want {
			t.Errorf("%s: a store that does not: %+v, %v", name, v, err)
		}
		f = memfake.New()
		f.Fail("Head", backend.ErrUnavailable)
		if _, err := check(context.Background(), &probeRun{be: f, prefix: "p/"}); err == nil {
			t.Errorf("%s: a store that is down gave a verdict", name)
		}
	}
}

// TestProbePresignTampering: a store that ignores the signature must not keep
// the flag, and nothing the probe tried may stay behind.
func TestProbePresignTampering(t *testing.T) {
	f := memfake.New().Serve(t)
	f.AcceptTampered(true)
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitDifference || !strings.Contains(out, "presign true false\n") || errOut != "presign: tampered_put_accepted\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if left := stored(t, f); len(left) != 0 {
		t.Fatalf("%d objects left", len(left))
	}
}

func TestProbeCopySource(t *testing.T) {
	r := &probeRun{prefix: "p/1/"}
	for in, want := range map[string]string{
		"https://s3.example/bkt/p/1/to?X-Amz-Date=1":       "/bkt/p/1/from",
		"https://bkt.s3.example/p/1/to?X-Amz-Date=1":       "/bkt/p/1/from",
		"https://s3.example/base/bkt/p/1/to?X-Amz-Expires": "/base/bkt/p/1/from",
	} {
		if got, err := r.copySource(in, "to", "from"); got != want || err != nil {
			t.Errorf("%s: %q, %v, want %q", in, got, err, want)
		}
	}
}

// TestProbePresignUnreachable: a store the client cannot reach gives no
// verdict, and the message names no host.
func TestProbePresignUnreachable(t *testing.T) {
	code, out, errOut := runProbeCmd(t, memfake.New(), "aws", "files")
	if code != exitFailure || out != "" || errOut != "rumbufs: probe: unavailable\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestProbePresignSignFailure(t *testing.T) {
	f := memfake.New().Serve(t)
	f.Fail("PresignPut", errors.New("boom"))
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitDifference || !strings.Contains(out, "presign true false\n") || errOut != "presign: sign_failed\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestProbeComparesAgainstEffectiveCaps(t *testing.T) {
	// A store that declares nothing (b2) but behaves fully: every row differs.
	code, out, _ := runProbeCmd(t, memfake.New().Serve(t), "b2", "files")
	if code != exitDifference || !strings.Contains(out, "server_side_copy false true\n") {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
}

func TestProbeCleansUp(t *testing.T) {
	f := memfake.New().Serve(t)
	if code, _, _ := runProbeCmd(t, f, "aws", "files"); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if left := stored(t, f); len(left) != 0 {
		t.Fatalf("%d objects left", len(left))
	}

	f = memfake.New().Serve(t)
	f.Fail("Copy", errors.New("boom")) // every copy check fails
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitDifference {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if left := stored(t, f); len(left) != 0 {
		t.Fatalf("%d objects left after a failing check", len(left))
	}
}

func TestProbeCleansUpAfterBackendFailure(t *testing.T) {
	f := memfake.New().Serve(t)
	f.FailN("Head", backend.ErrUnavailable, 100)
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitFailure || out != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if errOut != "rumbufs: probe: unavailable\n" {
		t.Fatalf("stderr %q", errOut)
	}
	if left := stored(t, f); len(left) != 0 {
		t.Fatalf("%d objects left", len(left))
	}
}

func TestProbeCleanupFailureExitsAtLeastOne(t *testing.T) {
	f := memfake.New().Serve(t)
	f.Fail("Delete", errors.New("boom"))
	code, out, errOut := runProbeCmd(t, f, "aws", "files")
	if code != exitFailure || strings.Count(out, "\n") != 8 {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	if !strings.Contains(errOut, "cleanup_incomplete") {
		t.Fatalf("stderr %q", errOut)
	}

	// A cleanup failure does not hide a difference.
	f = memfake.New().Serve(t)
	f.IgnoreCopyIfMatch(true)
	f.Fail("Delete", errors.New("boom"))
	if code, _, _ := runProbeCmd(t, f, "aws", "files"); code != exitDifference {
		t.Fatalf("exit %d, want 3", code)
	}
}

// recorder notes the raw key of every write.
type recorder struct {
	*memfake.Fake
	keys []string
}

func (r *recorder) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o backend.PutOptions) (backend.ObjectInfo, error) {
	r.keys = append(r.keys, k.Raw())
	return r.Fake.Put(ctx, k, body, size, o)
}

func (r *recorder) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	r.keys = append(r.keys, dst.Raw())
	return r.Fake.Copy(ctx, src, dst, o)
}

func TestProbeWritesOnlyUnderProbePrefix(t *testing.T) {
	rec := &recorder{Fake: memfake.New().Serve(t)}
	var out, errOut syncBuf
	hooks := serveHooks{newBackend: func(string, config.Store) (backend.Backend, error) { return rec, nil }}
	if code := dispatch(context.Background(), []string{"probe", "files"}, probeEnv("aws"), &out, &errOut, hooks); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if len(rec.keys) == 0 {
		t.Fatal("no writes recorded")
	}
	for _, k := range rec.keys {
		if !strings.HasPrefix(k, ".rumbufs/probe/") {
			t.Fatalf("write outside the probe prefix: %q", k)
		}
	}
}

func TestProbeUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"nosuch"},
		{"--bogus", "files"},
		{"files", "other"},
		{"--config"},
	} {
		code, out, errOut := runProbeCmd(t, memfake.New().Serve(t), "aws", args...)
		if code != exitUsage || out != "" || !strings.HasPrefix(errOut, "usage: rumbufs probe") {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestProbeConfigError(t *testing.T) {
	var out, errOut syncBuf
	code := dispatch(context.Background(), []string{"probe", "files"}, []string{"RUMBUFS_DEV=true"}, &out, &errOut, serveHooks{})
	if code != exitFailure || errOut.String() == "" {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

func TestProbeOutputHasNoSecrets(t *testing.T) {
	f := memfake.New().Serve(t)
	f.Fail("Copy", errors.New("https://secret.example/AKIDEXAMPLEVALUE"))
	_, out, errOut := runProbeCmd(t, f, "aws", "files")
	for _, s := range []string{"secret.example", "AKIDEXAMPLEVALUE", "SECRETEXAMPLEVALUE", ".rumbufs"} {
		if strings.Contains(out+errOut, s) {
			t.Fatalf("output contains %q: %q %q", s, out, errOut)
		}
	}
}

// normalises is a store that keeps every header but writes it its own way.
type normalises struct {
	*memfake.Fake
	drop bool
}

func (n normalises) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	info, err := n.Fake.Head(ctx, k, c)
	if info.ContentType != "" {
		info.ContentType += "; charset=UTF-8"
	}
	if info.CacheControl == "max-age=60" {
		info.CacheControl, info.ContentLanguage, info.Expires = "Max-Age = 60", "en-gb", "Wednesday, 21-Oct-37 07:28:00 GMT"
		if n.drop {
			info.ContentEncoding = ""
		}
	}
	return info, err
}

// TestProbeNormalisedHeaders: a header that comes back spelled differently is
// kept; one that does not come back is lost.
func TestProbeNormalisedHeaders(t *testing.T) {
	for _, drop := range []bool{false, true} {
		be := normalises{memfake.New().Serve(t), drop}
		var out, errOut syncBuf
		hooks := serveHooks{newBackend: func(string, config.Store) (backend.Backend, error) { return be, nil }}
		want, says := exitOK, "copy_replace_metadata true true\n"
		if drop {
			want, says = exitDifference, "copy_replace_metadata true false\n"
		}
		if code := dispatch(context.Background(), []string{"probe", "files"}, probeEnv("aws"), &out, &errOut, hooks); code != want || !strings.Contains(out.String(), says) {
			t.Errorf("drop %t: exit %d, want %d\n%s%s", drop, code, want, out.String(), errOut.String())
		}
	}
}
