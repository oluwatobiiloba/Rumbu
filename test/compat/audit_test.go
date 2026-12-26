//go:build compat

package compat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// auditTotal is the store size of the v0.2 exit gate (ADR 0018, verification 1).
const auditTotal = 10000

// TestPublicAudit is PUB-AUDIT: `rumbufs audit-public` names exactly the public
// objects of a store, among objects that another program stamped.
func TestPublicAudit(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			t.Parallel() // the stores do not share anything, and each needs minutes over the internet.
			rec(t, target, "PUB-AUDIT", "list_continuation")
			needs(t, target, "list_continuation")
			pubAudit(t, target)
		})
	}
}

type auditObject struct {
	key  string
	meta map[string]string
	want string // state reason class source key_type, or "" when not listed
}

// auditMix gives the objects under base: a tenth of each kind.
func auditMix(base string, n int) []auditObject {
	id := func(i int) string { return fmt.Sprintf("01938a3c-7d2e-7b1a-9c4d-%012x", i) }
	name := func(i int) string { return fmt.Sprintf("f%05d.bin", i) }
	stamp := func(vis, class, mark string) map[string]string {
		m := map[string]string{"rumbufs-visibility": vis, "rumbufs-classification": class, "rumbufs-key": mark}
		maps.DeleteFunc(m, func(_, v string) bool { return v == "" })
		return m
	}
	kinds := []struct {
		name       func(int) string
		meta       map[string]string
		want       string
		folderName string
	}{
		{name, nil, "", "none"},
		{name, stamp("private", "none", ""), "", "private"},
		{name, stamp("PUBLIC", "none", ""), "", "wrongcase"},
		{id, stamp("private", "pii", "generated"), "", "privatepii"},
		{name, stamp("public", "", ""), "public  none default chosen", "plain"},
		{name, stamp("public", "internal", ""), "public  internal object chosen", "internal"},
		{id, stamp("public", "pii", "generated"), "public  pii object generated", "pii"},
		{name, stamp("public", "pii", ""), "blocked public_pii_needs_opaque_key pii object chosen", "piichosen"},
		{name, stamp("public", "none", "generated"), "public  none object forged", "forged"},
		{id, stamp("public", "sensitive", "generated"), "blocked sensitive_cannot_be_public sensitive object generated", "sensitive"},
	}
	out := make([]auditObject, n)
	for i := range out {
		k := kinds[i%len(kinds)]
		out[i] = auditObject{base + k.folderName + "/" + k.name(i), k.meta, k.want}
	}
	return out
}

func pubAudit(t *testing.T, target string) {
	d := newDriver(t, target)
	id := newUUID(t)
	mix := auditMix(testKey(t, "pub-audit-"+id+"/"), auditTotal)
	// A few more under the rule that makes everything class pii.
	ruled := testKey(t, "pubrule/audit-"+id+"/")
	rules := []auditObject{
		{ruled + "chosen", map[string]string{"rumbufs-visibility": "public"}, "blocked public_pii_needs_opaque_key pii rule chosen"},
		{ruled + "01938a3c-7d2e-7b1a-9c4d-000000000001", map[string]string{"rumbufs-visibility": "public", "rumbufs-key": "generated"}, "public  pii rule generated"},
	}
	each := func(fn func(context.Context, key.Key, auditObject) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		g, ctx := errgroup.WithContext(ctx)
		g.SetLimit(32)
		for _, o := range slices.Concat(mix, rules) {
			g.Go(func() error {
				k, err := key.Parse(o.key)
				if err != nil {
					return err
				}
				return fn(ctx, k, o)
			})
		}
		return g.Wait()
	}
	t.Cleanup(func() {
		if err := each(func(ctx context.Context, k key.Key, _ auditObject) error { return d.Delete(ctx, k) }); err != nil {
			t.Errorf("cleanup: %s", errKind(err))
		}
	})
	start := time.Now()
	if err := each(func(ctx context.Context, k key.Key, o auditObject) error {
		_, err := d.Put(ctx, k, strings.NewReader("x"), 1, backend.PutOptions{Metadata: o.meta})
		return err
	}); err != nil {
		t.Fatalf("writing the objects: %s", errKind(err))
	}
	wrote := time.Since(start)

	start = time.Now()
	compareReport(t, target, testKey(t, "pub-audit-"+id+"/"), mix)
	t.Logf("%d objects written in %s, audited in %s", auditTotal, wrote.Round(time.Second), time.Since(start).Round(time.Second))
	compareReport(t, target, ruled, rules)
}

// compareReport runs the binary with the server's config and compares its
// report with what was written. It prints numbers and folder names only.
func compareReport(t *testing.T, target, prefix string, objs []auditObject) {
	t.Helper()
	srv := httpServer(t)
	cfg := filepath.Join(t.TempDir(), "rumbufs.yaml")
	if err := os.WriteFile(cfg, []byte(srv.config), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, rumbufsBin, "audit-public", "--config", cfg, "--json", target, prefix) //nolint:gosec // the binary this run just built.
	cmd.Env = srv.env
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("audit-public ended with %v, want exit status 3", err)
	}
	want := map[string]string{}
	for _, o := range objs {
		if o.want != "" {
			want[o.key] = strings.Join(strings.Fields(o.want), " ")
		}
	}
	type line struct {
		Type, Key, State, Reason, Classification string
		Source                                   string `json:"classification_source"`
		KeyType                                  string `json:"key_type"`
		Checked                                  int
		Complete                                 bool
	}
	wrong, done := 0, false
	for raw := range strings.Lines(string(out)) {
		var l line
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("a line is not JSON: %v", err)
		}
		if l.Type == "summary" {
			done = l.Complete && l.Checked == len(objs)
			continue
		}
		got := strings.Join(strings.Fields(strings.Join([]string{l.State, l.Reason, l.Classification, l.Source, l.KeyType}, " ")), " ")
		if want[l.Key] != got {
			if wrong++; wrong <= 5 {
				t.Errorf("%s: %q, want %q", filepath.Base(filepath.Dir(l.Key)), got, want[l.Key])
			}
		}
		delete(want, l.Key) // so a name listed twice is wrong the second time.
	}
	if wrong > 0 || len(want) > 0 || !done {
		t.Errorf("%d wrong lines, %d public objects missing, complete = %v", wrong, len(want), done)
	}
}
