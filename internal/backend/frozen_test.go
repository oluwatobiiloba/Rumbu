package backend

import (
	"maps"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenMetadata holds the metadata of stored objects: every later version
// must write these names and read what v0.1 wrote (ADR 0009).
func TestFrozenMetadata(t *testing.T) {
	id := "01a2aa02-e4a6-7d97-ba56-388c210f2d52"
	var lines []string
	for _, m := range []Meta{
		{Visibility: Private, ID: id},
		{Visibility: Public, Class: ClassNone, ID: id},
		{Visibility: Private, Class: ClassInternal, ID: id},
		{Visibility: Public, Class: ClassPII, KeyGenerated: true, ID: id, Filename: "résumé 1.pdf"},
		{Visibility: Private, Class: ClassSensitive, ID: id},
	} {
		enc := m.Encode()
		if got := DecodeMeta(enc); got != m {
			t.Errorf("read back %+v, want %+v", got, m)
		}
		for name, v := range maps.All(enc) {
			lines = append(lines, name+": "+v)
		}
	}
	frozen.Check(t, "metadata", dedupe(lines))
}

func dedupe(lines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}
