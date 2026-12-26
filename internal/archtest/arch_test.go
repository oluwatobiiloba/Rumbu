// Package archtest holds the import-boundary rules of the internal packages.
package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modPath = "github.com/oluwatobiiloba/rumbu/internal/"

// imports maps a package directory under internal/ (slash form, for example
// "backend/s3") to the import paths of its non-test files.
func imports(t *testing.T) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("..", filepath.Dir(p))
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(rel)
		if out[dir] == nil {
			out[dir] = map[string]bool{}
		}
		for _, im := range f.Imports {
			path, err := strconv.Unquote(im.Path.Value)
			if err != nil {
				return err
			}
			out[dir][path] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"key", "access", "backend", "backend/s3", "httpapi", "listing", "lru", "ratelimit", "clientip", "publicroute", "sniff", "sweeper", "token"} {
		if out[want] == nil {
			t.Fatalf("the walk found no package internal/%s", want)
		}
	}
	return out
}

// under reports whether dir is pkg or one of its sub-packages.
func under(dir, pkg string) bool { return dir == pkg || strings.HasPrefix(dir, pkg+"/") }

func isNet(p string) bool { return p == "net" || strings.HasPrefix(p, "net/") }

func TestImportBoundaries(t *testing.T) {
	all := imports(t)

	t.Run("key imports no net, os or io/fs", func(t *testing.T) {
		for dir, set := range all {
			if !under(dir, "key") {
				continue
			}
			for p := range set {
				if p == "os" || p == "io/fs" || strings.HasPrefix(p, "os/") || isNet(p) {
					t.Errorf("internal/%s imports %s", dir, p)
				}
			}
		}
	})

	t.Run("only backend/s3 imports aws", func(t *testing.T) {
		for dir, set := range all {
			for p := range set {
				if strings.HasPrefix(p, "github.com/aws/") && dir != "backend/s3" {
					t.Errorf("internal/%s imports %s", dir, p)
				}
			}
		}
	})

	t.Run("backend and access stay below the service layers", func(t *testing.T) {
		banned := []string{"httpapi", "auth", "transfer", "config", "obs"}
		for dir, set := range all {
			if !under(dir, "backend") && !under(dir, "access") {
				continue
			}
			for p := range set {
				for _, b := range banned {
					if p == modPath+b || strings.HasPrefix(p, modPath+b+"/") {
						t.Errorf("internal/%s imports internal/%s", dir, b)
					}
				}
			}
		}
	})

	t.Run("access does no I/O", func(t *testing.T) {
		banned := map[string]bool{
			"os": true, "io": true, "io/fs": true, "io/ioutil": true, "bufio": true, "syscall": true,
			"log": true, "log/slog": true, "database/sql": true, "embed": true,
		}
		for dir, set := range all {
			if !under(dir, "access") {
				continue
			}
			for p := range set {
				if banned[p] || isNet(p) || strings.HasPrefix(p, "os/") {
					t.Errorf("internal/%s imports %s", dir, p)
				}
			}
		}
	})

	t.Run("listing stays below config, obs, transfer and httpapi", func(t *testing.T) {
		for dir, set := range all {
			if !under(dir, "listing") {
				continue
			}
			for _, b := range []string{"config", "obs", "transfer", "httpapi"} {
				for p := range set {
					if p == modPath+b || strings.HasPrefix(p, modPath+b+"/") {
						t.Errorf("internal/%s imports internal/%s", dir, b)
					}
				}
			}
		}
	})

	t.Run("lru, ratelimit and clientip stay leaf packages", func(t *testing.T) {
		allowed := map[string][]string{"lru": nil, "ratelimit": {modPath + "lru"}, "clientip": nil}
		for pkg, ok := range allowed {
			for p := range all[pkg] {
				if strings.HasPrefix(p, modPath) && !slices.Contains(ok, p) {
					t.Errorf("internal/%s imports %s", pkg, p)
				}
			}
		}
	})

	t.Run("lru and ratelimit import no net/http, net or os", func(t *testing.T) {
		for _, pkg := range []string{"lru", "ratelimit"} {
			for p := range all[pkg] {
				if p == "net/http" || p == "net" || p == "os" {
					t.Errorf("internal/%s imports %s", pkg, p)
				}
			}
		}
	})

	t.Run("publicroute stays below httpapi, config and listing", func(t *testing.T) {
		for p := range all["publicroute"] {
			for _, b := range []string{"httpapi", "config", "listing"} {
				if p == modPath+b || strings.HasPrefix(p, modPath+b+"/") {
					t.Errorf("internal/publicroute imports internal/%s", b)
				}
			}
		}
	})

	t.Run("token knows only keys and classes, and does no I/O", func(t *testing.T) {
		banned := map[string]bool{"os": true, "log": true, "log/slog": true, "io/fs": true, "syscall": true}
		for p := range all["token"] {
			if strings.HasPrefix(p, modPath) && p != modPath+"key" && p != modPath+"backend" {
				t.Errorf("internal/token imports %s", p)
			}
			if banned[p] || isNet(p) {
				t.Errorf("internal/token imports %s", p)
			}
		}
	})

	t.Run("sweeper stays below httpapi and config", func(t *testing.T) {
		for p := range all["sweeper"] {
			for _, b := range []string{"httpapi", "config", "obs", "transfer"} {
				if p == modPath+b || strings.HasPrefix(p, modPath+b+"/") {
					t.Errorf("internal/sweeper imports internal/%s", b)
				}
			}
		}
	})

	t.Run("sniff imports nothing internal", func(t *testing.T) {
		for p := range all["sniff"] {
			if strings.HasPrefix(p, modPath) {
				t.Errorf("internal/sniff imports %s", p)
			}
		}
	})

	t.Run("only token imports paseto", func(t *testing.T) {
		for dir, set := range all {
			for p := range set {
				if strings.HasPrefix(p, "aidanwoods.dev/") && dir != "token" {
					t.Errorf("internal/%s imports %s", dir, p)
				}
			}
		}
	})

	t.Run("only tests import frozen", func(t *testing.T) {
		if all["frozen"] == nil {
			t.Fatal("the walk found no package internal/frozen")
		}
		for dir, set := range all {
			if set[modPath+"frozen"] {
				t.Errorf("internal/%s imports frozen outside its tests", dir)
			}
		}
	})

	t.Run("nothing imports httpapi", func(t *testing.T) {
		for dir, set := range all {
			if !under(dir, "httpapi") && set[modPath+"httpapi"] {
				t.Errorf("internal/%s imports httpapi", dir)
			}
		}
	})
}

// TestWhoConnects: the S3 driver is the only code of the server that opens a
// connection. The two commands connect to the operator's own addresses: the
// health check to this RumbuFS, the probe to URLs the store's driver signed.
// Webhooks and other caller-named addresses need a guarded dialer first.
func TestWhoConnects(t *testing.T) {
	allowed := map[string]bool{
		"internal/backend/s3/s3.go": true, "internal/netx/netx.go": true, "cmd/rumbufs/healthcheck.go": true, "cmd/rumbufs/probe.go": true,
		"internal/backend/backendtest/direct.go": true, // the tests every backend must pass
	}
	calls := regexp.MustCompile(`\b(?:http\.(?:Client|Transport|DefaultClient|DefaultTransport|Get|Head|Post|PostForm|NewRequest|NewRequestWithContext)|httputil\.\w+|(?:net|tls)\.(?:Dial\w*))\b`)
	found := map[string]bool{}
	for _, root := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join("..", "..", root), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p) //nolint:gosec // a source file of this repository.
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(filepath.ToSlash(p), "../../")
			for i, line := range strings.Split(string(src), "\n") {
				code, _, _ := strings.Cut(line, "//")
				if c := calls.FindString(code); c != "" {
					found[name] = true
					if !allowed[name] {
						t.Errorf("%s:%d uses %s", name, i+1, c)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !found["internal/backend/s3/s3.go"] {
		t.Error("the driver's own client was not found")
	}
}

// TestNightlyFuzzesAll: the nightly workflow has one job for each Fuzz function
// of the repository, and no job for one that is gone.
func TestNightlyFuzzesAll(t *testing.T) {
	jobs := map[string]bool{}
	src, err := os.ReadFile("../../.github/workflows/nightly.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\s+- \{pkg: \./(\S+), fuzz: (Fuzz\w+)\}$`).FindAllStringSubmatch(string(src), -1) {
		jobs[m[1]+" "+m[2]] = true
	}
	inCode := map[string]bool{}
	fuzz := regexp.MustCompile(`(?m)^func (Fuzz\w*)\(`)
	for _, root := range []string{"internal", "cmd", "test"} {
		err := filepath.WalkDir(filepath.Join("..", "..", root), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p) //nolint:gosec // a source file of this repository.
			if err != nil {
				return err
			}
			for _, m := range fuzz.FindAllStringSubmatch(string(src), -1) {
				inCode[strings.TrimPrefix(filepath.ToSlash(filepath.Dir(p)), "../../")+" "+m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(inCode) == 0 {
		t.Fatal("no Fuzz function found")
	}
	for f := range inCode {
		if !jobs[f] {
			t.Errorf("no nightly job for %s", f)
		}
	}
	for j := range jobs {
		if !inCode[j] {
			t.Errorf("the nightly job %s has no Fuzz function", j)
		}
	}
}

// TestNamesAreChecked: a store may read one name as another, so a request's key
// or prefix must go through the helpers in httpapi/objects.go, which check that.
func TestNamesAreChecked(t *testing.T) {
	parse := regexp.MustCompile(`\bkey\.(Parse|ParsePrefix|FromPath)\b`)
	files, err := filepath.Glob("../httpapi/*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files", err)
	}
	found := 0
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		src, err := os.ReadFile(p) //nolint:gosec // a source file of this repository.
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for line := range strings.Lines(string(src)) {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") {
				n += len(parse.FindAllString(line, -1))
			}
		}
		if found += n; n > 0 && filepath.Base(p) != "objects.go" {
			t.Errorf("%s makes a key itself; use keyFromPath, keyFrom or prefixFrom", p)
		}
	}
	if found != 3 {
		t.Errorf("httpapi makes keys in %d places, want the 3 helpers", found)
	}
}
