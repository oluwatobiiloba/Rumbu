package config

import (
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenNames holds the names an operator writes in the environment or in
// the config file.
func TestFrozenNames(t *testing.T) {
	var lines []string
	for _, f := range fieldList {
		l := "RUMBUFS_" + f.tmpl
		if f.file {
			l += " and _FILE"
		}
		if f.list {
			l += " list"
		}
		lines = append(lines, l)
	}
	for _, f := range ruleFields {
		lines = append(lines, "stores.<name>.rules[]."+f)
	}
	for _, p := range backend.PresetNames() {
		lines = append(lines, "preset "+p)
	}
	frozen.Check(t, "names", lines)
}
