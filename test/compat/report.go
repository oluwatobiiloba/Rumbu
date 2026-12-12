//go:build compat

// Package compat runs the backend, listing, copy and HTTP cases against real
// S3-compatible stores and writes a JSON report per target.
package compat

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Case statuses in a report.
const (
	statusPass        = "pass"
	statusFail        = "fail"
	statusUnsupported = "unsupported"
	statusObserved    = "observed"
)

// caseResult is one line of a report. Detail is for observations and for
// unsupported cases; it holds status codes, error kinds and booleans, never a
// key, a credential, an endpoint or a raw provider message.
type caseResult struct {
	ID         string `json:"id"`
	Capability string `json:"capability"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
}

// report is the file test/compat/out/<target>.json.
type report struct {
	Target       string       `json:"target"`
	Preset       string       `json:"preset"`
	RumbuVersion string       `json:"rumbu_version"`
	Started      string       `json:"started"`
	Cases        []caseResult `json:"cases"`
}

// entry is a case being recorded; its status is decided when the test ends.
type entry struct {
	target, id, capability string
	observed               bool
	detail                 string
}

var registry = struct {
	mu      sync.Mutex
	started time.Time
	byT     map[*testing.T]*entry
	results map[string][]caseResult
}{
	started: time.Now().UTC(),
	byT:     map[*testing.T]*entry{},
	results: map[string][]caseResult{},
}

// rec reports the case on t under id, with the status taken from t when it
// ends: fail when t failed, unsupported when it was skipped, observed when
// observe was called, else pass. Call it first in the case, so a case that
// stops early is still reported.
func rec(t *testing.T, target, id, capability string) {
	t.Helper()
	recEntry(t, target, id, capability)
}

func recEntry(t *testing.T, target, id, capability string) *entry {
	t.Helper()
	registry.mu.Lock()
	if e, ok := registry.byT[t]; ok {
		registry.mu.Unlock()
		return e
	}
	e := &entry{target: target, id: id, capability: capability}
	registry.byT[t] = e
	registry.mu.Unlock()
	t.Cleanup(func() {
		r := caseResult{ID: e.id, Capability: e.capability, Status: statusPass, Detail: e.detail}
		switch {
		case t.Failed():
			r.Status = statusFail
		case t.Skipped():
			r.Status = statusUnsupported
			if r.Detail == "" && e.capability != "" {
				r.Detail = "capability " + e.capability + " is false in the preset"
			}
		case e.observed:
			r.Status = statusObserved
		}
		registry.mu.Lock()
		delete(registry.byT, t)
		registry.results[e.target] = append(registry.results[e.target], r)
		registry.mu.Unlock()
	})
	return e
}

// observe records detail for the case on t. The case is reported observed
// unless an assertion on t fails, which makes it fail. A failed SDK call is
// itself an observation: put its error kind in detail, never its message.
func observe(t *testing.T, target, id, capability, detail string) {
	t.Helper()
	e := recEntry(t, target, id, capability)
	registry.mu.Lock()
	e.observed, e.detail = true, detail
	registry.mu.Unlock()
}

// gitVersion returns git describe, or "unknown" without git or a repository.
func gitVersion() string {
	out, err := exec.Command("git", "describe", "--tags", "--always", "--dirty").Output()
	if err != nil {
		return "unknown"
	}
	if v := strings.TrimSpace(string(out)); v != "" {
		return v
	}
	return "unknown"
}

// reportLabel is the target name a report is filed under. With
// RUMBU_COMPAT_CHECKSUMS set to anything but when_required it is
// <target>-when_supported (the matrix tool refuses dots in a target name), so
// the plain report of the same target is never overwritten. The report's
// preset stays the plain target.
func reportLabel(target string) string {
	if v := os.Getenv("RUMBU_COMPAT_CHECKSUMS"); v != "" && v != "when_required" {
		return target + "-" + v
	}
	return target
}

// writeReports writes out/<target>.json for every target, also when cases
// failed. A target with no recorded case gets an empty list.
func writeReports(dir string, targets []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // a report directory, not a secret.
		return err
	}
	version := gitVersion()
	registry.mu.Lock()
	defer registry.mu.Unlock()
	for _, target := range targets {
		cases := append([]caseResult{}, registry.results[target]...)
		sort.SliceStable(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
		data, err := json.MarshalIndent(report{
			Target: reportLabel(target), Preset: target, RumbuVersion: version,
			Started: registry.started.Format(time.RFC3339), Cases: cases,
		}, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, reportLabel(target)+".json"), append(data, '\n'), 0o644); err != nil { //nolint:gosec // a report, not a secret.
			return err
		}
	}
	return nil
}
