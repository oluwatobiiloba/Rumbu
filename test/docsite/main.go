// Command docsite finishes the docs site that mdBook built. The Markdown is
// written for GitHub, where every file of the repository can be linked. The
// site holds only the pages in docs/SUMMARY.md, so a link to anything else is
// pointed at GitHub. It also turns Mermaid code into diagrams, and fails on a
// link that leads nowhere. Run it once on a fresh build:
//
//	go run ./test/docsite <repository> <site> <git ref>
package main

import (
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	repoURL = "https://github.com/oluwatobiiloba/rumbufs"
	spec    = "api/openapi.yaml" // shown as apiPage on the site
	apiPage = "api.html"
	mermaid = "mermaid.min.js"
)

var (
	link    = regexp.MustCompile(`(<a [^>]*?href=")([^"]*)(")`)
	anchor  = regexp.MustCompile(` id="([^"]*)"`)
	diagram = regexp.MustCompile(`(?s)<pre><code class="language-mermaid">(.*?)</code></pre>`)
)

const drawDiagrams = `<script src="%s"></script>
<script>mermaid.initialize({startOnLoad: true, theme: /navy|coal|ayu/.test(document.documentElement.className) ? "dark" : "default"});</script>
</body>`

type site struct {
	repo, ref string
	pages     map[string]string          // path in the site -> HTML
	ids       map[string]map[string]bool // path in the site -> anchors
	files     map[string]bool
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: docsite <repository> <site> <git ref>")
		os.Exit(2)
	}
	n, err := finish(os.Args[1], os.Args[2], os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, "docsite:", err)
		os.Exit(1)
	}
	fmt.Printf("docsite: %d links ok\n", n)
}

// finish rewrites the pages in dir and returns how many links it checked.
func finish(repo, dir, ref string) (int, error) {
	s := site{repo: repo, ref: ref, pages: map[string]string{}, ids: map[string]map[string]bool{}, files: map[string]bool{}}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // the folder that the caller names.
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		s.files[rel] = true
		// The API page is made by another tool. 404.html and toc.html hold only
		// mdBook's own navigation, relative to another place.
		if path.Ext(rel) != ".html" || rel == apiPage || rel == "404.html" || rel == "toc.html" {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // a page of the site that was just built.
		if err != nil {
			return err
		}
		s.pages[rel] = string(b)
		s.ids[rel] = map[string]bool{}
		for _, m := range anchor.FindAllStringSubmatch(string(b), -1) {
			s.ids[rel][html.UnescapeString(m[1])] = true
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n := 0
	var broken []error
	for page, body := range s.pages {
		body = link.ReplaceAllStringFunc(body, func(tag string) string {
			m := link.FindStringSubmatch(tag)
			n++
			to, err := s.target(page, html.UnescapeString(m[2]))
			if err != nil {
				broken = append(broken, fmt.Errorf("%s: %w", page, err))
			}
			return m[1] + html.EscapeString(to) + m[3]
		})
		if diagram.MatchString(body) {
			if !s.files[mermaid] {
				return n, errors.New("the site has diagrams but no " + mermaid)
			}
			for _, m := range diagram.FindAllStringSubmatch(body, -1) {
				// It ends a statement there, and the diagram becomes an error message.
				if d := html.UnescapeString(m[1]); strings.HasPrefix(d, "sequenceDiagram") && strings.Contains(d, ";") {
					broken = append(broken, fmt.Errorf("%s: a sequence diagram with a semicolon", page))
				}
			}
			body = diagram.ReplaceAllString(body, `<pre class="mermaid">$1</pre>`)
			body = strings.Replace(body, "</body>", fmt.Sprintf(drawDiagrams, relative(page, mermaid)), 1)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(page)), []byte(body), 0o644); err != nil { //nolint:gosec // public pages.
			return n, err
		}
	}
	if n == 0 {
		return 0, errors.New("no links found: is this a site that mdBook built?")
	}
	return n, errors.Join(broken...)
}

// target returns what href on page should be.
func (s site) target(page, href string) (string, error) {
	u, err := url.Parse(href)
	if err != nil {
		return href, err
	}
	if u.Scheme != "" || u.Host != "" {
		return href, nil
	}
	to := page
	if u.Path != "" {
		to = path.Join(path.Dir(page), u.Path)
	}
	// mdBook names the page of a README.md index.html, but not in every link.
	if index := path.Join(path.Dir(to), "index.html"); path.Base(to) == "README.html" && s.files[index] {
		href, to = strings.Replace(href, "README.html", "index.html", 1), index
	}
	if s.files[to] {
		if ids, ok := s.ids[to]; ok && u.Fragment != "" && !ids[u.Fragment] {
			return href, fmt.Errorf("%s has no such heading", href)
		}
		return href, nil
	}
	// mdBook turned .md into .html, also where it has no such page.
	in := path.Join("docs", path.Dir(page), u.Path)
	for _, p := range []string{in, strings.TrimSuffix(in, ".html") + ".md", path.Join(path.Dir(in), "README.md")} {
		if strings.HasPrefix(p, "..") || (p != in && !strings.HasSuffix(in, ".html")) ||
			(path.Base(p) == "README.md" && path.Base(in) != "index.html" && path.Base(in) != "README.html") {
			continue
		}
		fi, err := os.Stat(filepath.Join(s.repo, filepath.FromSlash(p)))
		if err != nil {
			continue
		}
		if p == spec && s.files[apiPage] {
			return relative(page, apiPage), nil
		}
		kind := "blob"
		if fi.IsDir() {
			kind = "tree"
		}
		out := repoURL + "/" + kind + "/" + s.ref + "/" + p
		if u.Fragment != "" {
			out += "#" + u.Fragment
		}
		return out, nil
	}
	return href, fmt.Errorf("%s leads nowhere", href)
}

// relative returns the way from page to a file at the top of the site.
func relative(page, file string) string {
	return strings.Repeat("../", strings.Count(page, "/")) + file
}
