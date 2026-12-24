// Package frozen holds the names, values and formats that become permanent
// with v0.1 to a list kept beside the code. Only tests import it.
//
// A line that is gone or different breaks a client, a config file, a stored
// object or an archived audit log. It needs an owner ruling and a line in the
// upgrade note. A new line is an addition: record it with UPDATE_FROZEN=1.
package frozen

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const updateVar = "UPDATE_FROZEN"

// Check compares lines with testdata/frozen/<name>.txt of the package under
// test. Order does not matter.
func Check(t testing.TB, name string, lines []string) {
	t.Helper()
	got := slices.Clone(lines)
	slices.Sort(got)
	path := filepath.Join("testdata", "frozen", name+".txt")
	if os.Getenv(updateVar) == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.Join(got, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path) //nolint:gosec // a fixed folder and a name from the test.
	if err != nil {
		t.Fatal(err)
	}
	gone, added := diff(strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n"), got)
	for _, l := range gone {
		t.Errorf("%s: %q is gone or changed. This breaks what v0.1 promised: it needs an owner ruling and an upgrade note", path, l)
	}
	for _, l := range added {
		t.Errorf("%s: %q is new. Check the name, it becomes permanent; then run the test with %s=1", path, l, updateVar)
	}
}

// diff returns the lines only in want and the lines only in got.
func diff(want, got []string) (gone, added []string) {
	for _, l := range want {
		if !slices.Contains(got, l) {
			gone = append(gone, l)
		}
	}
	for _, l := range got {
		if !slices.Contains(want, l) {
			added = append(added, l)
		}
	}
	return gone, added
}

// JSONFields lists the JSON members of a struct type as "<prefix><name> <kind>",
// with "optional" where the member can be left out.
func JSONFields(prefix string, t reflect.Type) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		line := prefix + name + " " + f.Type.String()
		if strings.Contains(opts, "omitempty") {
			line += " optional"
		}
		out = append(out, line)
	}
	return out
}
