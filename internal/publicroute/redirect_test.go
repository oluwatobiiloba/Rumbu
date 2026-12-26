package publicroute

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

func ptr[T any](v T) *T { return &v }

func rules(t *testing.T, def access.DefaultClass, rs ...access.Rule) *access.Policy {
	t.Helper()
	p, _, err := access.NewPolicy(def, rs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// redirectRig serves "d/**" with redirects on. Links live five minutes, less
// under a rule. asked collects what the rules allowed.
func redirectRig(t *testing.T, more ...access.Rule) (r *rig, asked *[]time.Duration) {
	t.Helper()
	r = newRig(t, opts{pol: rules(t, access.DefaultAuto, append([]access.Rule{{Match: "d/**", PublicRedirect: ptr(true)}}, more...)...)})
	r.mem.Serve(t)
	asked = &[]time.Duration{}
	r.h.d.LinkTTL = func(ruleMax time.Duration) (time.Duration, error) {
		*asked = append(*asked, ruleMax)
		if ruleMax > 0 {
			return min(ruleMax, 5*time.Minute), nil
		}
		return 5 * time.Minute, nil
	}
	return r, asked
}

// redirects reads rumbufs_public_redirects_total.
func redirects(t *testing.T, r *rig) float64 {
	t.Helper()
	return counter(t, r.metrics, "rumbufs_public_redirects_total")
}

// TestRedirectOnlyUnclassified is the exit gate of v0.2: over every combination
// of what is stamped and what the rules say, a redirect appears only for an
// object that is public now and has class none.
func TestRedirectOnlyUnclassified(t *testing.T) {
	classes := []backend.Class{backend.ClassUnset, backend.ClassNone, backend.ClassInternal, backend.ClassPII, backend.ClassSensitive}
	bools := []*bool{nil, ptr(false), ptr(true)}
	sent, streams, hidden := 0, 0, 0
	for _, def := range []access.DefaultClass{access.DefaultAuto, access.DefaultNone, access.DefaultInternal, access.DefaultPII, access.DefaultSensitive} {
		for _, on := range bools {
			for _, presign := range bools {
				for _, ceiling := range []*backend.Visibility{nil, ptr(backend.Private), ptr(backend.Public)} {
					for _, ruleClass := range classes {
						r, _ := redirectRig(t)
						r.h.d.Policies["s"] = rules(t, def, access.Rule{Match: "d/**", PublicRedirect: on, PresignDirect: presign, MaxVisibility: ceiling, Class: ruleClass, MaxBytes: 1})
						for _, vis := range []backend.Visibility{backend.Private, backend.Public} {
							for _, cls := range classes {
								for _, gen := range []bool{false, true} {
									r.put(t, "d/x", "x", "text/plain", backend.Meta{Visibility: vis, Class: cls, KeyGenerated: gen})
									// Worked out by hand, not with the code under test.
									class := max(cls, ruleClass)
									if class == backend.ClassUnset {
										class = map[access.DefaultClass]backend.Class{
											access.DefaultAuto: backend.ClassNone, access.DefaultNone: backend.ClassNone, access.DefaultInternal: backend.ClassInternal,
											access.DefaultPII: backend.ClassPII, access.DefaultSensitive: backend.ClassSensitive,
										}[def]
									}
									public := vis == backend.Public && (ceiling == nil || *ceiling == backend.Public) &&
										class != backend.ClassSensitive && (class != backend.ClassPII || gen)
									want := http.StatusNotFound
									if public {
										want = http.StatusOK
										if on != nil && *on && class == backend.ClassNone && (presign == nil || *presign) {
											want = http.StatusFound
										}
									}
									w := r.do("GET", "/p/s/d/x")
									if w.Code != want || (w.Header().Get("Location") != "") != (want == http.StatusFound) {
										t.Fatalf("default %v, redirect %v, presign %v, ceiling %v, rule class %v, stamped %v %v generated %v: %d, want %d",
											def, on, presign, ceiling, ruleClass, vis, cls, gen, w.Code, want)
									}
									switch want {
									case http.StatusFound:
										sent++
									case http.StatusOK:
										streams++
									default:
										hidden++
									}
								}
							}
						}
						if t.Failed() {
							return
						}
					}
				}
			}
		}
	}
	if sent == 0 || streams == 0 || hidden == 0 {
		t.Errorf("%d redirects, %d streams, %d hidden: a case is missing", sent, streams, hidden)
	}
}

func TestRedirectAnswer(t *testing.T) {
	r, asked := redirectRig(t, access.Rule{Match: "d/**", PublicCacheTTL: ptr(10 * time.Minute)})
	r.put(t, "d/app.zip", "0123456789", "application/zip", backend.Meta{Visibility: backend.Public, Filename: "naïve app.zip"})
	w := r.do("GET", "/p/s/d/app.zip")
	h := w.Header()
	if w.Code != http.StatusFound || w.Body.Len() != 0 {
		t.Fatalf("%d with %d bytes", w.Code, w.Body.Len())
	}
	names := headerNames(w)
	slices.Sort(names)
	if want := []string{"Cache-Control", "Content-Length", "Location", "Referrer-Policy", "X-Content-Type-Options"}; !slices.Equal(names, want) {
		t.Errorf("headers %v, want %v", names, want)
	}
	if h.Get("Cache-Control") != "no-store" || h.Get("Content-Length") != "0" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers %v", h)
	}
	if !slices.Equal(r.mem.Calls()[1:], []string{"Head", "PresignGet"}) || !slices.Equal(*asked, []time.Duration{0}) {
		t.Errorf("calls %v, rule limits %v", r.mem.Calls(), *asked)
	}
	if n := redirects(t, r); n != 1 {
		t.Errorf("rumbufs_public_redirects_total = %v", n)
	}
	if r.audit.Len() != 0 || r.logs.Len() != 0 {
		t.Errorf("audit %q, logs %q", r.audit, r.logs)
	}

	link := h.Get("Location")
	u, err := url.Parse(link)
	if err != nil || !slices.Contains(slices.Concat(slices.Collect(mapValues(u.Query()))...), "300") {
		t.Errorf("the link does not live 300 seconds (%v)", err)
	}
	// The type is signed too, so that the store cannot send another one.
	if err == nil && u.Query().Get("response-content-type") != "application/zip" {
		t.Errorf("the link does not fix the media type")
	}
	// What the visitor then gets is what RumbuFS would have sent.
	for _, tc := range []struct {
		rng, body string
		status    int
	}{{"", "0123456789", 200}, {"bytes=2-4", "234", 206}} {
		req, err := http.NewRequest(http.MethodGet, link, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.rng != "" {
			req.Header.Set("Range", tc.rng)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != tc.status || string(b) != tc.body {
			t.Errorf("range %q: %d %q (%v)", tc.rng, resp.StatusCode, b, err)
		}
		for name, want := range map[string]string{
			"Content-Type": "application/zip", "Cache-Control": "public, max-age=600",
			"Content-Disposition": "attachment; filename*=UTF-8''na%C3%AFve%20app.zip",
		} {
			if got := resp.Header.Get(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	}
}

func mapValues(q url.Values) func(func([]string) bool) {
	return func(yield func([]string) bool) {
		for _, v := range q {
			if !yield(v) {
				return
			}
		}
	}
}

// TestRedirectHidesWhatExists: a private, an unstamped and a missing object
// give the same answer for the same store calls, with and without a condition.
func TestRedirectHidesWhatExists(t *testing.T) {
	r, _ := redirectRig(t)
	r.put(t, "d/private", "x", "text/plain", backend.Meta{Visibility: backend.Private, Class: backend.ClassNone})
	r.put(t, "d/pii", "x", "text/plain", backend.Meta{Visibility: backend.Public, Class: backend.ClassPII})
	r.mem.PutRaw("d/unstamped", []byte("x"), nil)
	for _, hdr := range [][]string{nil, {"Range", "bytes=0-0"}, {"If-None-Match", "*"}, {"If-Match", `"x"`}, {"If-Range", `"x"`, "Range", "bytes=0-0"}} {
		for _, k := range []string{"missing", "private", "pii", "unstamped"} {
			before := r.calls()
			w := r.do("GET", "/p/s/d/"+k, hdr...)
			assertFixed(t, k+" "+strings.Join(hdr, ","), w, 404, want404)
			if got := r.mem.Calls()[before:]; !slices.Equal(got, []string{"Head"}) {
				t.Errorf("%s %v: calls %v", k, hdr, got)
			}
		}
	}
	if n := redirects(t, r); n != 0 {
		t.Errorf("%v redirects counted", n)
	}
}

func TestRedirectNegativeCache(t *testing.T) {
	r, _ := redirectRig(t)
	r.h.neg = newNegCache(5*time.Second, 10, r.clk.Now, nil)
	r.do("GET", "/p/s/d/later")
	before := r.calls()
	assertFixed(t, "remembered", r.do("GET", "/p/s/d/later"), 404, want404)
	if r.calls() != before {
		t.Error("a remembered 404 reached the store")
	}
	r.put(t, "d/later", "x", "text/plain", pub(backend.ClassNone))
	r.h.Forget("s", mk(t, "d/later"))
	if w := r.do("GET", "/p/s/d/later"); w.Code != http.StatusFound {
		t.Errorf("after Forget: %d", w.Code)
	}
}

func TestRedirectConditions(t *testing.T) {
	r, _ := redirectRig(t)
	r.put(t, "d/a", "0123456789", "text/plain", pub(backend.ClassNone))
	info, err := r.mem.Head(context.Background(), mk(t, "d/a"), backend.Conditions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		hdr  []string
		want int
	}{
		{[]string{"If-None-Match", info.ETag}, 304},
		{[]string{"If-None-Match", `"other"`}, 302},
		{[]string{"If-Match", `"other"`}, 412},
		{[]string{"If-Match", info.ETag}, 302},
		{[]string{"Range", "bytes=0-1"}, 302},
		{[]string{"Range", "bytes=100-"}, 302}, // the store says 416.
		{[]string{"If-Range", `"other"`, "Range", "bytes=0-1"}, 302},
	} {
		before := r.calls()
		w := r.do("GET", "/p/s/d/a", tc.hdr...)
		want := []string{"Head"}
		if tc.want == 302 {
			want = append(want, "PresignGet")
		}
		if got := r.mem.Calls()[before:]; w.Code != tc.want || !slices.Equal(got, want) {
			t.Errorf("%v: %d, calls %v; want %d, %v", tc.hdr, w.Code, got, tc.want, want)
		}
	}
}

// TestRedirectStreamsClassified: a public object with a class is served as
// before, with its audit line and headers.
func TestRedirectStreamsClassified(t *testing.T) {
	for _, cls := range []backend.Class{backend.ClassInternal, backend.ClassPII} {
		r, _ := redirectRig(t)
		r.put(t, "d/a", "0123456789", "text/plain", pub(cls))
		w := r.do("GET", "/p/s/d/a")
		if w.Code != 200 || w.Body.String() != "0123456789" || w.Header().Get("Content-Security-Policy") != "sandbox" {
			t.Errorf("%v: %d %q %v", cls, w.Code, w.Body, w.Header())
		}
		if !strings.Contains(r.audit.String(), `"class":"`+cls.String()+`"`) && !strings.Contains(r.audit.String(), cls.String()) {
			t.Errorf("%v: no audit line: %q", cls, r.audit)
		}
		w = r.do("GET", "/p/s/d/a", "Range", "bytes=2-4")
		if w.Code != 206 || w.Body.String() != "234" {
			t.Errorf("%v: range %d %q", cls, w.Code, w.Body)
		}
	}
}

// TestRedirectKeepsForeignMetadata: the store would show all metadata of an
// object, so one with entries of another program is streamed (R245).
func TestRedirectKeepsForeignMetadata(t *testing.T) {
	r, _ := redirectRig(t)
	own := backend.Meta{Visibility: backend.Public, Class: backend.ClassNone, Filename: "a.txt", ID: "01938a3c-7d2e-7b1a-9c4d-2f6e8a0b1c3d", KeyGenerated: true}.Encode()
	for name, want := range map[string]int{"": 302, "uploaded-by": 200, "Rumbufs-Note": 200} {
		m := maps.Clone(own)
		if name != "" {
			m[name] = "jane@example.com"
		}
		r.mem.PutRaw("d/a", []byte("body"), m)
		w := r.do("GET", "/p/s/d/a")
		if w.Code != want || (want == 200 && w.Body.String() != "body") {
			t.Errorf("with %q: %d %q, want %d", name, w.Code, w.Body, want)
		}
		for h, v := range w.Header() {
			if strings.Contains(strings.Join(v, ""), "jane") {
				t.Errorf("with %q: the answer shows it in %s", name, h)
			}
		}
	}
}

// TestRedirectJudgesEachRequest: nothing about an object is remembered.
func TestRedirectJudgesEachRequest(t *testing.T) {
	r, _ := redirectRig(t)
	for _, step := range []struct {
		meta backend.Meta
		want int
	}{
		{pub(backend.ClassNone), 302},
		{pub(backend.ClassPII), 200},
		{pub(backend.ClassNone), 302},
		{backend.Meta{Visibility: backend.Private}, 404},
	} {
		r.put(t, "d/a", "x", "text/plain", step.meta)
		if w := r.do("GET", "/p/s/d/a"); w.Code != step.want {
			t.Errorf("%+v: %d, want %d", step.meta, w.Code, step.want)
		}
	}
}

func TestRedirectOff(t *testing.T) {
	for name, prep := range map[string]func(*rig){
		"no lifetime allowed": func(r *rig) {
			r.h.d.LinkTTL = func(time.Duration) (time.Duration, error) { return 0, errors.New("too short") }
		},
		"no lifetime given":   func(r *rig) { r.h.d.LinkTTL = nil },
		"store cannot sign":   func(r *rig) { r.be.noPresign = true },
		"name without a rule": func(*rig) {},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := redirectRig(t)
			prep(r)
			k := "d/a"
			if name == "name without a rule" {
				k = "e/a"
			}
			r.put(t, k, "body", "text/plain", pub(backend.ClassNone))
			if w := r.do("GET", "/p/s/"+k); w.Code != 200 || w.Body.String() != "body" || w.Header().Get("Location") != "" {
				t.Errorf("%d %q %v", w.Code, w.Body, w.Header())
			}
		})
	}
	// Names that can never redirect cost no extra request.
	for _, never := range []access.Rule{{Match: "d/**", PresignDirect: ptr(false)}, {Match: "d/**", Class: backend.ClassInternal}, {Match: "d/**", PublicRedirect: ptr(false)}} {
		r, _ := redirectRig(t, never)
		r.put(t, "d/a", "x", "text/plain", pub(backend.ClassNone))
		if w := r.do("GET", "/p/s/d/a"); w.Code != 200 || !slices.Equal(r.mem.Calls()[1:], []string{"Get"}) {
			t.Errorf("%+v: %d, calls %v", never, w.Code, r.mem.Calls()[1:])
		}
	}
	r, asked := redirectRig(t, access.Rule{Match: "d/short/**", SignedURLMaxTTL: time.Minute})
	r.put(t, "d/short/a", "x", "text/plain", pub(backend.ClassNone))
	if w := r.do("GET", "/p/s/d/short/a"); w.Code != 302 || !slices.Equal(*asked, []time.Duration{time.Minute}) {
		t.Errorf("%d, rule limits %v", w.Code, *asked)
	}
}

func TestRedirectFailures(t *testing.T) {
	r, _ := redirectRig(t)
	r.put(t, "d/a", "x", "text/plain", pub(backend.ClassNone))
	r.mem.FailN("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable}, 1)
	assertFixed(t, "Head fails", r.do("GET", "/p/s/d/a"), 503, want503)
	r.mem.FailN("PresignGet", &backend.Error{Op: "PresignGet", Kind: backend.ErrBackend}, 1)
	assertFixed(t, "signing fails", r.do("GET", "/p/s/d/a"), 503, want503)
	if strings.Contains(r.logs.String(), "d/a") || strings.Count(r.logs.String(), "request failed") != 2 {
		t.Errorf("logs %q", r.logs)
	}
	if n := redirects(t, r); n != 0 {
		t.Errorf("%v redirects counted", n)
	}
	if w := r.do("GET", "/p/s/d/a"); w.Code != 302 {
		t.Errorf("a failure was remembered: %d", w.Code)
	}
}
