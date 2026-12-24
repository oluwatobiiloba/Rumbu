package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/matrix.md")

var fixedNow = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

func TestMatrixRender(t *testing.T) {
	out := t.TempDir()
	if err := run("testdata/in", out, fixedNow); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "matrix.md")) //nolint:gosec // a temp directory.
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "matrix.md")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil { //nolint:gosec // a golden file.
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden) //nolint:gosec // a fixed testdata path.
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("matrix.md differs from %s; run go test ./test/compat/matrix -update and review the diff\n--- got ---\n%s", golden, got)
	}
}

func TestMatrixListsFailuresFirst(t *testing.T) {
	got := render([]report{{Target: "a", Cases: []caseResult{{ID: "X", Status: "fail"}}}})
	fail, matrix := strings.Index(got, "## Failures"), strings.Index(got, "## Matrix")
	if fail < 0 || matrix < 0 || fail > matrix {
		t.Errorf("the failures section is not before the matrix")
	}
	if !strings.Contains(got, "| X | a |") {
		t.Errorf("the failing case is not listed")
	}
}

func TestHistoryNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	r := report{Target: "garage", Started: "2026-12-12T10:00:00Z"}
	var names []string
	for i, body := range []string{"one", "two", "three"} {
		name, err := writeHistory(dir, r, []byte(body), fixedNow)
		if err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		names = append(names, name)
	}
	want := []string{"2026-12-12-garage.json", "2026-12-12-garage-2.json", "2026-12-12-garage-3.json"}
	for i, name := range want {
		if names[i] != name {
			t.Errorf("file %d is %s, want %s", i, names[i], name)
		}
		got, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // a temp directory.
		if err != nil || string(got) != []string{"one", "two", "three"}[i] {
			t.Errorf("%s holds %q (%v)", name, got, err)
		}
	}
}

func TestRunTwiceKeepsHistory(t *testing.T) {
	out := t.TempDir()
	for range 2 {
		if err := run("testdata/in", out, fixedNow); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"2026-12-12-garage.json", "2026-12-12-garage-2.json", "2026-12-12-seaweedfs.json", "2026-12-12-seaweedfs-2.json"} {
		if _, err := os.Stat(filepath.Join(out, "history", name)); err != nil {
			t.Errorf("missing history file %s", name)
		}
	}
}

func TestTwoReportsForOneTarget(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	raw, err := os.ReadFile("testdata/in/garage.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"garage.json", "garage-old.json"} {
		if err := os.WriteFile(filepath.Join(in, name), raw, 0o600); err != nil { //nolint:gosec // a fixed name in a test folder.
			t.Fatal(err)
		}
	}
	if err := run(in, out, fixedNow); err == nil || !strings.Contains(err.Error(), "another report is also for garage") {
		t.Errorf("got %v", err)
	}
}

func TestParseReportRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"path in the target": `{"target":"../x","cases":[]}`,
		"unknown status":     `{"target":"a","cases":[{"id":"X","status":"maybe"}]}`,
		"duplicate case":     `{"target":"a","cases":[{"id":"X","status":"pass"},{"id":"X","status":"pass"}]}`,
		"not JSON":           `nope`,
	} {
		if _, err := parseReport([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
