package harness

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Result is one outcome of one spike case against one target.
type Result struct{ Case, Target, Outcome, Detail string }

// Prefix returns the key prefix a spike run must confine itself to.
func Prefix(spike string) string {
	return "spike/" + spike + "/" + time.Now().UTC().Format("20060102T150405") + "/"
}

func cell(s string) string {
	s = strings.ReplaceAll(Redact(s), "|", `\|`)
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
}

// WriteTable writes a Markdown table with cases as rows and targets as
// columns, followed by any non-empty details. Missing cells read "not run".
func WriteTable(w io.Writer, rs []Result) {
	var cases, targets []string
	seenCase, seenTarget := map[string]bool{}, map[string]bool{}
	cells := map[[2]string]string{}
	for _, r := range rs {
		if !seenCase[r.Case] {
			seenCase[r.Case] = true
			cases = append(cases, r.Case)
		}
		if !seenTarget[r.Target] {
			seenTarget[r.Target] = true
			targets = append(targets, r.Target)
		}
		cells[[2]string{r.Case, r.Target}] = r.Outcome
	}

	header := append([]string{"Case"}, targets...)
	fmt.Fprintf(w, "| %s |\n", strings.Join(mapCells(header), " | "))
	fmt.Fprintf(w, "|%s\n", strings.Repeat(" --- |", len(header)))
	for _, c := range cases {
		row := []string{c}
		for _, t := range targets {
			o, ok := cells[[2]string{c, t}]
			if !ok || o == "" {
				o = "not run"
			}
			row = append(row, o)
		}
		fmt.Fprintf(w, "| %s |\n", strings.Join(mapCells(row), " | "))
	}

	wrote := false
	for _, r := range rs {
		if r.Detail == "" {
			continue
		}
		if !wrote {
			fmt.Fprintln(w, "\nDetails:")
			wrote = true
		}
		fmt.Fprintf(w, "- %s / %s: %s\n", cell(r.Case), cell(r.Target), cell(r.Detail))
	}
}

func mapCells(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = cell(s)
	}
	return out
}
