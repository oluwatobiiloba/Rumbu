package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

var argForm = regexp.MustCompile(`--[a-z]*|<[a-z]+>`)

// TestFrozenCommands holds the commands, their arguments and the exit codes
// scripts rely on.
func TestFrozenCommands(t *testing.T) {
	lines := []string{
		fmt.Sprintf("exit ok %d", exitOK), fmt.Sprintf("exit failure %d", exitFailure),
		fmt.Sprintf("exit usage %d", exitUsage), fmt.Sprintf("exit difference %d", exitDifference),
	}
	for l := range strings.Lines(usage) {
		// "  name   description": the wording may change, the rest may not.
		if name, desc, ok := strings.Cut(strings.TrimPrefix(l, "  "), "  "); ok && strings.HasPrefix(l, "  ") {
			lines = append(lines, strings.Join(append([]string{"command", name}, argForm.FindAllString(desc, -1)...), " "))
		}
	}
	frozen.Check(t, "commands", lines)
}
