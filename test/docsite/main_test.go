package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFinish(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	write(t, repo, map[string]string{"../x.md": "", "docs/README.md": "", "README.md": "", "api/openapi.yaml": "", "docs/plan.md": "", "docs/raw/x.txt": "", "docs/stores/README.md": ""})
	const top = `<h1 id="top">x</h1>`
	for _, c := range []struct{ name, page, in, want, err string }{
		{"a page", "a/b.html", `<a href="../index.html#top">`, `<a href="../index.html#top">`, ""},
		{"the same page", "b.html", top + `<a href="#top">`, top + `<a href="#top">`, ""},
		{"another site", "b.html", `<a class="x" href="https://example.com/a?b=1&amp;c=2">`, `<a class="x" href="https://example.com/a?b=1&amp;c=2">`, ""},
		{"a README on the site", "b.html", `<a href="s/README.html#top">`, `<a href="s/index.html#top">`, ""},
		{"a page left out", "a/b.html", `<a href="../plan.html#x">`, `<a href="` + repoURL + `/blob/v1/docs/plan.md#x">`, ""},
		{"a README left out", "b.html", `<a href="stores/README.html">`, `<a href="` + repoURL + `/blob/v1/docs/stores/README.md">`, ""},
		{"a file above docs", "b.html", `<a href="../README.html">`, `<a href="` + repoURL + `/blob/v1/README.md">`, ""},
		{"a folder", "b.html", `<a href="raw/">`, `<a href="` + repoURL + `/tree/v1/docs/raw">`, ""},
		{"the contract", "a/b.html", `<a href="../../api/openapi.yaml">`, `<a href="../api.html">`, ""},
		{"a diagram", "a/b.html", `<a href="#"><pre><code class="language-mermaid">sequenceDiagram
A-&gt;&gt;B: x</code></pre></body>`, `<pre class="mermaid">sequenceDiagram
A-&gt;&gt;B: x</pre><script src="../mermaid.min.js">`, ""},
		{"a diagram that Mermaid refuses", "b.html", `<a href="#"><pre><code class="language-mermaid">sequenceDiagram
A-&gt;&gt;B: x; y</code></pre></body>`, "", "semicolon"},
		{"no such page", "b.html", `<a href="gone.html">`, "", "gone.html leads nowhere"},
		{"no such heading", "b.html", `<a href="index.html#gone">`, "", "index.html#gone has no such heading"},
		{"no such heading here", "b.html", `<a href="#gone">`, "", "#gone has no such heading"},
		{"outside the repository", "b.html", `<a href="../../x.html">`, "", "leads nowhere"},
		{"a missing index is not another README", "b.html", `<a href="raw/index.html">`, "", "leads nowhere"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{"index.html": top, "s/index.html": top, "api.html": "", "mermaid.min.js": "", "404.html": `<a href="nowhere">`, c.page: c.in})
			_, err := finish(repo, dir, "v1")
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Errorf("got %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, c.page)) //nolint:gosec // a file this test wrote.
			if err != nil || !strings.Contains(string(got), c.want) {
				t.Errorf("got %s (%v)\nwant %s", got, err, c.want)
			}
		})
	}
	if _, err := finish(repo, t.TempDir(), "v1"); err == nil {
		t.Error("an empty site passed")
	}
}

var (
	mdLink    = regexp.MustCompile(`\]\(([^()\s]+)\)`)
	mdCode    = regexp.MustCompile("`[^`]*`")
	mdHeading = regexp.MustCompile(`^#{1,6} +(.*)$`)
	mdAnchor  = regexp.MustCompile(`<a (?:id|name)="([^"]+)"`)
)

// readMarkdown returns the links and the anchors of a file as GitHub has them.
func readMarkdown(t *testing.T, p string) (links []string, ids map[string]bool) {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // a file of this repository.
	if err != nil {
		t.Fatal(err)
	}
	ids = map[string]bool{}
	fence := ""
	for l := range strings.Lines(string(b)) {
		l = strings.TrimRight(l, "\r\n")
		if s := strings.TrimSpace(l); fence != "" || strings.HasPrefix(s, "```") {
			switch {
			case fence == "":
				fence = s[:len(s)-len(strings.TrimLeft(s, "`"))]
			case strings.HasPrefix(s, fence) && strings.Trim(s, "`") == "":
				fence = ""
			}
			continue
		}
		if m := mdHeading.FindStringSubmatch(l); m != nil {
			id := slug(mdLink.ReplaceAllString(m[1], "]"))
			for n, base := 1, id; ids[id]; n++ {
				id = base + "-" + string(rune('0'+n))
			}
			ids[id] = true
		}
		for _, m := range mdAnchor.FindAllStringSubmatch(l, -1) {
			ids[m[1]] = true
		}
		for _, m := range mdLink.FindAllStringSubmatch(mdCode.ReplaceAllString(l, "x"), -1) {
			links = append(links, m[1])
		}
	}
	return links, ids
}

func slug(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == ' ':
			return '-'
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r):
			return unicode.ToLower(r)
		}
		return -1
	}, strings.TrimSpace(s))
}

// TestMarkdownLinks: every link between files works on GitHub, in the documents
// that are kept up to date.
func TestMarkdownLinks(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".superpowers", ".cache", "node_modules", "dist", "testdata", "archive", "superpowers", "handover":
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(p) != ".md" {
			return nil
		}
		links, own := readMarkdown(t, p)
		rel, _ := filepath.Rel(root, p)
		for _, l := range links {
			file, frag, _ := strings.Cut(l, "#")
			if strings.Contains(file, ":") {
				continue
			}
			n++
			ids := own
			if file != "" {
				to := filepath.Join(filepath.Dir(p), filepath.FromSlash(file))
				if _, err := os.Stat(to); err != nil {
					t.Errorf("%s: %s leads nowhere", rel, l)
					continue
				}
				if filepath.Ext(to) != ".md" {
					continue
				}
				_, ids = readMarkdown(t, to)
			}
			if frag != "" && !ids[frag] {
				t.Errorf("%s: %s has no such heading", rel, l)
			}
		}
		return nil
	})
	if err != nil || n < 500 {
		t.Errorf("checked %d links (%v), want at least 500", n, err)
	}
}
