package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/config"
	"github.com/oluwatobiiloba/rumbu/internal/frozen"
)

const auditID = "01938a3c-7d2e-7b1a-9c4d-2f6e8a0b1c3d"

func runAudit(t *testing.T, f *memfake.Fake, doc string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rumbufs.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut syncBuf
	hooks := serveHooks{newBackend: func(string, config.Store) (backend.Backend, error) {
		if f == nil {
			return nil, errors.New("https://secret-endpoint.example refused SECRETEXAMPLEVALUE")
		}
		return f, nil
	}}
	code = dispatch(context.Background(), append([]string{"audit-public", "--config", path}, args...), []string{"RUMBUFS_DEV=true"}, &out, &errOut, hooks)
	return code, out.String(), errOut.String()
}

func public(more ...string) map[string]string {
	m := map[string]string{"rumbufs-visibility": "public"}
	for i := 0; i+1 < len(more); i += 2 {
		m[more[i]] = more[i+1]
	}
	return m
}

// mixedStore has one object of every kind the report knows.
func mixedStore() *memfake.Fake {
	f := memfake.New()
	f.PutRaw("private.txt", []byte("1"), nil)
	f.PutRaw("logo.png", []byte("22"), public())
	f.PutRaw("avatars/"+auditID, []byte("333"), public("rumbufs-classification", "pii", "rumbufs-key", "generated"))
	f.PutRaw("avatars/jane.png", []byte("4444"), public("rumbufs-classification", "pii"))
	f.PutRaw("avatars/john.png", []byte("55555"), public("rumbufs-classification", "pii", "rumbufs-key", "generated"))
	f.PutRaw("kyc/passport.pdf", []byte("666666"), public())
	f.PutRaw("public/drafts/a \u202egnp.exe", []byte("7"), public())
	f.PutRaw("folder/", nil, public())
	return f
}

func TestAuditPublicText(t *testing.T) {
	code, out, errOut := runAudit(t, mixedStore(), policyDoc, "docs")
	want := `blocked  pii        object   chosen     public_pii_needs_opaque_key  avatars/jane.png
public   pii        object   forged     -                            avatars/john.png
blocked  sensitive  rule     chosen     sensitive_cannot_be_public   kyc/passport.pdf
public   none       default  chosen     -                            logo.png
blocked  none       default  chosen     visibility_above_ceiling     "public/drafts/a \u202egnp.exe"
`
	want = "public   pii        object   generated  -                            avatars/" + auditID + "\n" + want
	if code != exitDifference || out != want {
		t.Errorf("exit %d, stdout:\n%s\nwant:\n%s", code, out, want)
	}
	if w := "checked 7 files: 3 public (2 of class pii), 3 blocked, 1 with a forged key mark; 1 names skipped\n4 files need a look\n"; errOut != w {
		t.Errorf("stderr:\n%s\nwant:\n%s", errOut, w)
	}
}

func TestAuditPublicJSON(t *testing.T) {
	code, out, errOut := runAudit(t, mixedStore(), policyDoc, "--json", "docs")
	if code != exitDifference || errOut != "4 files need a look\n" {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 7 {
		t.Fatalf("%d lines, want 6 objects and a summary:\n%s", len(lines), out)
	}
	var john publicObject
	if err := json.Unmarshal([]byte(lines[2]), &john); err != nil {
		t.Fatal(err)
	}
	if john.LastModified == "" {
		t.Error("no last_modified")
	}
	john.LastModified = ""
	if want := (publicObject{V: 1, Type: "object", Key: "avatars/john.png", State: "public", Classification: "pii", ClassificationSource: "object", KeyType: "forged", NeedsReview: true, Size: 5}); john != want {
		t.Errorf("got %+v, want %+v", john, want)
	}
	if !strings.Contains(lines[5], `"state":"blocked","reason":"visibility_above_ceiling"`) || strings.Contains(lines[4], "reason") {
		t.Errorf("reasons:\n%s\n%s", lines[4], lines[5])
	}
	var sum publicSummary
	if err := json.Unmarshal([]byte(lines[6]), &sum); err != nil {
		t.Fatal(err)
	}
	if want := (publicSummary{V: 1, Type: "summary", Checked: 7, Public: 3, PublicPII: 2, Blocked: 3, Forged: 1, NeedsReview: 4, Skipped: 1, Complete: true}); sum != want {
		t.Errorf("summary = %+v, want %+v", sum, want)
	}
}

func TestAuditPublicNothingOdd(t *testing.T) {
	// The prefix keeps the odd ones out.
	for _, args := range [][]string{{"docs", "logo"}, {"docs", "--", "logo"}, {"docs", "none/"}} {
		if code, _, errOut := runAudit(t, mixedStore(), policyDoc, args...); code != exitOK || strings.Contains(errOut, "need a look") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
	}
}

func TestAuditPublicIncomplete(t *testing.T) {
	refused := &backend.Error{Op: "Head", Kind: backend.ErrUnavailable, Cause: "secret-endpoint"}
	for name, tc := range map[string]struct {
		prep func(*memfake.Fake)
		word string
	}{
		"a read fails":       {func(f *memfake.Fake) { f.Fail("Head", refused) }, "unavailable"},
		"the listing fails":  {func(f *memfake.Fake) { f.Fail("List", &backend.Error{Op: "List", Kind: backend.ErrThrottled}) }, "throttled"},
		"an unknown failure": {func(f *memfake.Fake) { f.Fail("List", errors.New("dial secret-endpoint")) }, "error"},
		"the listing repeats": {func(f *memfake.Fake) {
			f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
				p.Truncated, p.NextToken = true, ""
				return p
			})
		}, "listing_broken"},
	} {
		t.Run(name, func(t *testing.T) {
			f := mixedStore()
			tc.prep(f)
			code, out, errOut := runAudit(t, f, policyDoc, "--json", "docs")
			if code != exitFailure || errOut != "rumbufs: audit-public: incomplete: "+tc.word+"\n" {
				t.Errorf("exit %d, stderr %q", code, errOut)
			}
			if !strings.HasSuffix(out, `"complete":false}`+"\n") {
				t.Errorf("stdout ends without an incomplete summary:\n%s", out)
			}
		})
	}
	code, out, errOut := runAudit(t, nil, policyDoc, "docs")
	if code != exitFailure || out != "" || errOut != "rumbufs: audit-public: cannot create the backend\n" {
		t.Errorf("no backend: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// failingWriter is a full disk.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left") }

func TestAuditPublicOutputFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rumbufs.yaml")
	if err := os.WriteFile(path, []byte(policyDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	hooks := serveHooks{newBackend: func(string, config.Store) (backend.Backend, error) { return mixedStore(), nil }}
	for _, format := range []string{"--json", "--"} {
		var errOut syncBuf
		if code := dispatch(context.Background(), []string{"audit-public", "--config", path, format, "docs"}, []string{"RUMBUFS_DEV=true"}, failingWriter{}, &errOut, hooks); code != exitFailure {
			t.Errorf("%s: exit %d, stderr %q", format, code, errOut.String())
		}
	}
}

func TestAuditPublicUsage(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		msg  string
	}{
		"no store":        {nil, "usage:"},
		"three names":     {[]string{"docs", "a", "b"}, "usage:"},
		"unknown flag":    {[]string{"--fix", "docs"}, "usage:"},
		"two configs":     {[]string{"--config", "x", "docs"}, "usage:"},
		"unknown store":   {[]string{"nope"}, "unknown store"},
		"invalid prefix":  {[]string{"docs", "a/../SECRETKEY"}, "invalid prefix"},
		"reserved prefix": {[]string{"docs", ".rumbufs/"}, "invalid prefix"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runAudit(t, mixedStore(), policyDoc, tc.args...)
			if code != exitUsage || out != "" || !strings.Contains(errOut, tc.msg) || strings.Contains(errOut, "SECRETKEY") {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
	if code, out, _ := runAudit(t, nil, policyDoc, "--help"); code != exitOK || out != auditPublicUsage {
		t.Errorf("--help: exit %d, stdout %q", code, out)
	}
	if code, _, errOut := runAudit(t, nil, "dev: true\nstores: nonsense\n", "docs"); code != exitFailure || !strings.HasPrefix(errOut, "rumbufs: ") {
		t.Errorf("refused config: exit %d, stderr %q", code, errOut)
	}
}

// TestFrozenAuditPublic holds the fields and values of --json.
func TestFrozenAuditPublic(t *testing.T) {
	lines := append(frozen.JSONFields("object.", reflect.TypeFor[publicObject]()), frozen.JSONFields("summary.", reflect.TypeFor[publicSummary]())...)
	for _, err := range []error{access.ErrVisibilityAboveCeiling, access.ErrSensitiveCannotBePublic, access.ErrPublicPIINeedsOpaqueKey} {
		lines = append(lines, "reason "+blockReason(err))
	}
	_, out, _ := runAudit(t, mixedStore(), policyDoc, "--json", "docs")
	seen := map[string]bool{}
	for l := range strings.Lines(out) {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"type", "state", "key_type"} {
			if v, ok := m[f].(string); ok && !seen[f+v] {
				seen[f+v] = true
				lines = append(lines, "value "+f+" "+v)
			}
		}
	}
	frozen.Check(t, "auditpublic", lines)
}
