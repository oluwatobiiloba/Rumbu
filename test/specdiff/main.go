// Command specdiff compares api/openapi.yaml with the last release and fails
// on a change that breaks clients of a frozen contract.
//
// The contract is frozen from the first release candidate (R223). Against an
// alpha or a beta the changes are listed and the exit code is 0.
//
// Removing an error code does not count as breaking for oasdiff. The list in
// internal/httpapi/testdata/frozen holds those.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	tool = "github.com/oasdiff/oasdiff@v1.46.0"
	spec = "api/openapi.yaml"
)

// change is one breaking change as oasdiff reports it.
type change struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	Operation string `json:"operation"`
	Path      string `json:"path"`
}

func (c change) String() string {
	return strings.TrimSpace(c.Operation+" "+c.Path) + ": " + c.Text + " [" + c.ID + "]"
}

var preRelease = regexp.MustCompile(`-(alpha|beta)\.`)

// base picks the release to compare with from tags, newest first: the newest
// frozen one, or the newest of all while nothing is frozen.
func base(tags []string) (tag string, frozen bool) {
	for _, t := range tags {
		if !preRelease.MatchString(t) {
			return t, true
		}
	}
	if len(tags) == 0 {
		return "", false
	}
	return tags[0], false
}

// breaking leaves out the one addition oasdiff reports that the contract
// allows: a new error code (ADR 0017 section 3). A client that meets a code it
// does not know goes by the HTTP status.
func breaking(all []change) []change {
	var out []change
	for _, c := range all {
		if c.ID == "response-property-enum-value-added" && strings.Contains(c.Text, "to the `code` response property") {
			continue
		}
		out = append(out, c)
	}
	return out
}

func output(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...) //nolint:gosec // fixed programs; the tag comes from this repository.
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", name, args[0], err, strings.TrimSpace(errOut.String()))
	}
	return out, nil
}

func run(against string) (failed bool, err error) {
	raw, err := output("git", "-c", "versionsort.suffix=-", "tag", "--merged", "HEAD", "--sort=-v:refname", "--list", "v*")
	if err != nil {
		return false, err
	}
	tag, frozen := base(strings.Fields(string(raw)))
	if against != "" {
		tag, frozen = against, true
	}
	if tag == "" {
		return false, errors.New("no release tag is reachable from HEAD (a shallow clone has none)")
	}
	old, err := output("git", "show", tag+":"+spec)
	if err != nil {
		return false, err
	}
	dir, err := os.MkdirTemp("", "specdiff")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	oldPath := filepath.Join(dir, "old.yaml")
	if err := os.WriteFile(oldPath, old, 0o600); err != nil {
		return false, err
	}
	res, err := output("go", "run", tool, "breaking", oldPath, spec, "--format", "json")
	if err != nil {
		return false, err
	}
	var all []change
	if len(bytes.TrimSpace(res)) > 0 {
		if err := json.Unmarshal(res, &all); err != nil {
			return false, fmt.Errorf("oasdiff answered something else than JSON: %w", err)
		}
	}
	found := breaking(all)
	for _, c := range found {
		fmt.Println(c)
	}
	fmt.Printf("specdiff: %d breaking changes since %s (frozen: %t)\n", len(found), tag, frozen)
	return frozen && len(found) > 0, nil
}

func main() {
	against := flag.String("against", "", "compare with this tag or commit, as if it were frozen")
	flag.Parse()
	failed, err := run(*against)
	if err != nil {
		fmt.Fprintln(os.Stderr, "specdiff:", err)
		os.Exit(2)
	}
	if failed {
		fmt.Fprintln(os.Stderr, "specdiff: the contract is frozen; such a change needs an owner ruling and the next minor release")
		os.Exit(1)
	}
}
