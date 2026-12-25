package access

import (
	"errors"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func vp(v backend.Visibility) *backend.Visibility { return &v }
func bp(b bool) *bool                             { return &b }
func dp(d time.Duration) *time.Duration           { return &d }

func mustKey(t testing.TB, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatalf("key.Parse(%q): %v", s, err)
	}
	return k
}

func TestParseDefaultClass(t *testing.T) {
	for s, want := range map[string]DefaultClass{"auto": DefaultAuto, "none": DefaultNone, "internal": DefaultInternal, "pii": DefaultPII, "sensitive": DefaultSensitive} {
		got, ok := ParseDefaultClass(s)
		if !ok || got != want || got.String() != s {
			t.Errorf("ParseDefaultClass(%q) = %v, %v", s, got, ok)
		}
	}
	for _, s := range []string{"", "Auto", "PII", " pii", "x"} {
		if _, ok := ParseDefaultClass(s); ok {
			t.Errorf("ParseDefaultClass(%q) accepted", s)
		}
	}
}

func TestNewPolicyErrors(t *testing.T) {
	_, _, err := NewPolicy(DefaultAuto, []Rule{
		{Match: "a/*/c", Visibility: vp(backend.Public)},
		{Match: "a/**", Visibility: vp(backend.Private)},
	})
	var ce *ConflictError
	if !errors.As(err, &ce) {
		t.Fatalf("want ConflictError, got %v", err)
	}
	want := `rules 1 and 2 set visibility differently, are equally specific (prefix "a/") and both match "a/x/c"`
	if ce.Error() != want {
		t.Errorf("message = %q, want %q", ce.Error(), want)
	}

	bad := []struct {
		name  string
		rule  Rule
		field string
	}{
		{"cache 2h", Rule{Match: "a/**", PublicCacheTTL: dp(2 * time.Hour)}, "public_cache_ttl"},
		{"cache negative", Rule{Match: "a/**", PublicCacheTTL: dp(-time.Second)}, "public_cache_ttl"},
		{"only match", Rule{Match: "a/**"}, ""},
		{"bad pattern", Rule{Match: "img*", MaxBytes: 1}, "match"},
		{"empty types", Rule{Match: "a/**", AllowedTypes: []string{}}, "allowed_types"},
		{"upper types", Rule{Match: "a/**", AllowedTypes: []string{"Image/PNG"}}, "allowed_types"},
		{"param types", Rule{Match: "a/**", AllowedTypes: []string{"image/png; q=1"}}, "allowed_types"},
		{"ttl negative", Rule{Match: "a/**", SignedURLMaxTTL: -1}, "signed_url_max_ttl"},
		{"ttl under a second", Rule{Match: "a/**", SignedURLMaxTTL: time.Second - 1}, "signed_url_max_ttl"},
		{"bytes negative", Rule{Match: "a/**", MaxBytes: -5}, "max_bytes"},
	}
	for _, c := range bad {
		_, _, err := NewPolicy(DefaultAuto, []Rule{{Match: "z/**", MaxBytes: 1}, c.rule})
		var re *RuleError
		if !errors.As(err, &re) {
			t.Errorf("%s: want RuleError, got %v", c.name, err)
			continue
		}
		if re.Rule != 2 {
			t.Errorf("%s: Rule = %d, want 2", c.name, re.Rule)
		}
		if c.field != "" && re.Field != c.field {
			t.Errorf("%s: Field = %q, want %q", c.name, re.Field, c.field)
		}
	}

	ok := [][]Rule{
		{{Match: "a/*/x", Visibility: vp(backend.Public)}, {Match: "a/*/y", Visibility: vp(backend.Private)}},
		{{Match: "a/b/**", Visibility: vp(backend.Public)}, {Match: "a/b/**", Visibility: vp(backend.Public)}},
		{{Match: "a/b/", Visibility: vp(backend.Public)}, {Match: "a/b/**", Visibility: vp(backend.Private)}},
	}
	for i, rs := range ok {
		if _, _, err := NewPolicy(DefaultAuto, rs); err != nil {
			t.Errorf("ok case %d: %v", i, err)
		}
	}
}

func TestNewPolicyWarnsDisjointTypes(t *testing.T) {
	_, warns, err := NewPolicy(DefaultAuto, []Rule{
		{Match: "x/**", AllowedTypes: []string{"image/*"}},
		{Match: "x/y/**", AllowedTypes: []string{"text/plain"}},
		{Match: "w/**", AllowedTypes: []string{"image/*"}},
		{Match: "w/v/**", AllowedTypes: []string{"image/png"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "rules 1 and 2") || strings.Contains(warns[0], "\n") {
		t.Errorf("warnings = %q", warns)
	}
}

const mib = 1 << 20

func example3() []Rule {
	return []Rule{
		{Match: "public/**", Visibility: vp(backend.Public)},
		{Match: "public/drafts/**", Visibility: vp(backend.Private), MaxVisibility: vp(backend.Private)},
		{Match: "public/ids/**", Class: backend.ClassPII},
		{Match: "kyc/**", Class: backend.ClassSensitive, SignedURLMaxTTL: 5 * time.Minute, MaxBytes: 20 * mib},
		{Match: "kyc/*/scans/**", Class: backend.ClassPII, SignedURLMaxTTL: 15 * time.Minute, MaxBytes: 5 * mib},
		{Match: "a/*/c", Visibility: vp(backend.Public)},
		{Match: "a/b/**", Visibility: vp(backend.Private)},
	}
}

func TestEvaluateExamples(t *testing.T) {
	p, _, err := NewPolicy(DefaultAuto, example3())
	if err != nil {
		t.Fatal(err)
	}
	e := p.Evaluate(mustKey(t, "public/drafts/x.txt"))
	if want := (Setting[backend.Visibility]{Value: backend.Private, Set: true, Rules: []int{2, 1}}); !reflect.DeepEqual(e.Visibility, want) {
		t.Errorf("drafts visibility = %+v", e.Visibility)
	}
	if want := (Setting[backend.Visibility]{Value: backend.Private, Set: true, Rules: []int{2}}); !reflect.DeepEqual(e.MaxVisibility, want) {
		t.Errorf("drafts max = %+v", e.MaxVisibility)
	}
	if e.Class.Set || len(e.Matched) != 2 || e.Matched[1].Rule != 2 || e.Matched[1].Prefix != "public/drafts/" || e.Matched[1].Specificity != 14 {
		t.Errorf("drafts: %+v", e)
	}

	e = p.Evaluate(mustKey(t, "public/ids/a.png"))
	if e.Visibility.Value != backend.Public || !e.Visibility.Set || !reflect.DeepEqual(e.Visibility.Rules, []int{1}) {
		t.Errorf("ids visibility = %+v", e.Visibility)
	}
	if want := (Setting[backend.Class]{Value: backend.ClassPII, Set: true, Rules: []int{3}}); !reflect.DeepEqual(e.Class, want) {
		t.Errorf("ids class = %+v", e.Class)
	}

	e = p.Evaluate(mustKey(t, "kyc/u1/scans/a.png"))
	if want := (Setting[backend.Class]{Value: backend.ClassSensitive, Set: true, Rules: []int{4, 5}}); !reflect.DeepEqual(e.Class, want) {
		t.Errorf("kyc class = %+v", e.Class)
	}
	if want := (Setting[time.Duration]{Value: 5 * time.Minute, Set: true, Rules: []int{4, 5}}); !reflect.DeepEqual(e.SignedURLMaxTTL, want) {
		t.Errorf("kyc ttl = %+v", e.SignedURLMaxTTL)
	}
	if want := (Setting[int64]{Value: 5 * mib, Set: true, Rules: []int{4, 5}}); !reflect.DeepEqual(e.MaxBytes, want) {
		t.Errorf("kyc bytes = %+v", e.MaxBytes)
	}
	if e.Visibility.Set {
		t.Errorf("kyc visibility set: %+v", e.Visibility)
	}

	e = p.Evaluate(mustKey(t, "a/b/c"))
	if want := (Setting[backend.Visibility]{Value: backend.Private, Set: true, Rules: []int{7, 6}}); !reflect.DeepEqual(e.Visibility, want) {
		t.Errorf("a/b/c = %+v", e.Visibility)
	}
	e = p.Evaluate(mustKey(t, "a/x/c"))
	if e.Visibility.Value != backend.Public || !reflect.DeepEqual(e.Visibility.Rules, []int{6}) {
		t.Errorf("a/x/c = %+v", e.Visibility)
	}
	e = p.Evaluate(mustKey(t, "a/b/z"))
	if e.Visibility.Value != backend.Private || !reflect.DeepEqual(e.Visibility.Rules, []int{7}) {
		t.Errorf("a/b/z = %+v", e.Visibility)
	}
	e = p.Evaluate(mustKey(t, "notes/t"))
	if len(e.Matched) != 0 || e.Visibility.Set || e.Class.Set || e.MaxBytes.Set {
		t.Errorf("notes/t = %+v", e)
	}

	// Examples 1 and 2.
	p2, _, err := NewPolicy(DefaultAuto, []Rule{
		{Match: "public/**", Visibility: vp(backend.Public)},
		{Match: "avatars/**", Class: backend.ClassPII, PublicCacheTTL: dp(10 * time.Minute)},
		{Match: "kyc/**", Class: backend.ClassSensitive, SignedURLMaxTTL: 5 * time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	e = p2.Evaluate(mustKey(t, "avatars/u1.png"))
	if e.Visibility.Set || e.Class.Value != backend.ClassPII || !e.PublicCacheTTL.Set || e.PublicCacheTTL.Value != 10*time.Minute {
		t.Errorf("avatars = %+v", e)
	}
	e = p2.Evaluate(mustKey(t, "kyc/passport.jpg"))
	if e.Class.Value != backend.ClassSensitive || e.SignedURLMaxTTL.Value != 5*time.Minute {
		t.Errorf("kyc = %+v", e)
	}
	e = p2.Evaluate(mustKey(t, "public/logo.png"))
	if e.Visibility.Value != backend.Public || e.Class.Set || e.PublicCacheTTL.Set {
		t.Errorf("logo = %+v", e)
	}
}

func TestCeilingsAndTypes(t *testing.T) {
	p, _, err := NewPolicy(DefaultAuto, []Rule{
		{Match: "c/**", PresignDirect: bp(true), PublicCacheTTL: dp(time.Hour), MaxVisibility: vp(backend.Public), AllowedTypes: []string{"image/*", "text/plain"}},
		{Match: "c/d/**", PresignDirect: bp(false), PublicCacheTTL: dp(0), MaxVisibility: vp(backend.Private), AllowedTypes: []string{"image/png"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := p.Evaluate(mustKey(t, "c/d/x"))
	if e.PresignDirect.Value || !e.PresignDirect.Set || !reflect.DeepEqual(e.PresignDirect.Rules, []int{1, 2}) {
		t.Errorf("presign = %+v", e.PresignDirect)
	}
	if e.PublicCacheTTL.Value != 0 || !e.PublicCacheTTL.Set {
		t.Errorf("cache = %+v", e.PublicCacheTTL)
	}
	if e.MaxVisibility.Value != backend.Private {
		t.Errorf("max vis = %+v", e.MaxVisibility)
	}
	for ct, want := range map[string]bool{"image/png": true, "IMAGE/PNG; charset=x": true, "image/jpeg": false, "text/plain": false} {
		if got := e.TypeAllowed(ct); got != want {
			t.Errorf("TypeAllowed(%q) = %v, want %v", ct, got, want)
		}
	}
	e = p.Evaluate(mustKey(t, "c/x"))
	if !e.TypeAllowed("image/gif") || !e.TypeAllowed("text/plain") || e.TypeAllowed("application/pdf") {
		t.Error("c/x types wrong")
	}
	if !p.Evaluate(mustKey(t, "zzz")).TypeAllowed("anything/at-all") {
		t.Error("no list should allow everything")
	}
}

func matchedNums(e Eval) []int {
	out := []int{}
	for _, m := range e.Matched {
		out = append(out, m.Rule)
	}
	return out
}

func TestEvaluateRuleLists(t *testing.T) {
	type want struct {
		matched, vis, class []int
	}
	p3, _, err := NewPolicy(DefaultAuto, example3())
	if err != nil {
		t.Fatal(err)
	}
	p12, _, err := NewPolicy(DefaultAuto, []Rule{
		{Match: "public/**", Visibility: vp(backend.Public)},
		{Match: "avatars/**", Class: backend.ClassPII, PublicCacheTTL: dp(10 * time.Minute)},
		{Match: "kyc/**", Class: backend.ClassSensitive, SignedURLMaxTTL: 5 * time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		p    *Policy
		key  string
		want want
	}{
		{p3, "public/drafts/x.txt", want{[]int{1, 2}, []int{2, 1}, nil}},
		{p3, "public/ids/a.png", want{[]int{1, 3}, []int{1}, []int{3}}},
		{p3, "kyc/u1/scans/a.png", want{[]int{4, 5}, nil, []int{4, 5}}},
		{p3, "a/b/c", want{[]int{6, 7}, []int{7, 6}, nil}},
		{p3, "a/x/c", want{[]int{6}, []int{6}, nil}},
		{p3, "a/b/z", want{[]int{7}, []int{7}, nil}},
		{p3, "notes/t", want{[]int{}, nil, nil}},
		{p12, "public/logo.png", want{[]int{1}, []int{1}, nil}},
		{p12, "reports/q3.pdf", want{[]int{}, nil, nil}},
		{p12, "avatars/u1.png", want{[]int{2}, nil, []int{2}}},
		{p12, "kyc/passport.jpg", want{[]int{3}, nil, []int{3}}},
	}
	for _, c := range cases {
		e := c.p.Evaluate(mustKey(t, c.key))
		if got := matchedNums(e); !reflect.DeepEqual(got, c.want.matched) {
			t.Errorf("%s: matched = %v, want %v", c.key, got, c.want.matched)
		}
		if !reflect.DeepEqual(e.Visibility.Rules, c.want.vis) {
			t.Errorf("%s: visibility rules = %v, want %v", c.key, e.Visibility.Rules, c.want.vis)
		}
		if !reflect.DeepEqual(e.Class.Rules, c.want.class) {
			t.Errorf("%s: class rules = %v, want %v", c.key, e.Class.Rules, c.want.class)
		}
	}
	e := p3.Evaluate(mustKey(t, "kyc/u1/scans/a.png"))
	if e.Matched[0].Specificity != 4 || e.Matched[1].Specificity != 4 || e.Matched[1].Prefix != "kyc/" || e.Matched[1].Pattern != "kyc/*/scans/**" {
		t.Errorf("kyc matched = %+v", e.Matched)
	}
	e = p12.Evaluate(mustKey(t, "avatars/u1.png"))
	if !reflect.DeepEqual(e.PublicCacheTTL.Rules, []int{2}) {
		t.Errorf("avatars ttl rules = %v", e.PublicCacheTTL.Rules)
	}
	e = p12.Evaluate(mustKey(t, "kyc/passport.jpg"))
	if !reflect.DeepEqual(e.SignedURLMaxTTL.Rules, []int{3}) {
		t.Errorf("kyc ttl rules = %v", e.SignedURLMaxTTL.Rules)
	}
}

// canon is an Eval with every rule number mapped back to its pattern, so two
// policies with the same rules in a different order can be compared.
type canon struct {
	Matched         []string
	Visibility      backend.Visibility
	VisSet          bool
	VisWinner       string
	VisOthers       []string
	Class           backend.Class
	ClassRules      []string
	MaxVisibility   backend.Visibility
	MaxVisRules     []string
	PresignDirect   bool
	PresignRules    []string
	SignedTTL       time.Duration
	SignedRules     []string
	CacheTTL        time.Duration
	CacheRules      []string
	MaxBytes        int64
	MaxBytesRules   []string
	AllowedTypeSets []string
	Allowed         map[string]bool
}

func canonOf(e Eval) canon {
	name := map[int]string{}
	for _, m := range e.Matched {
		name[m.Rule] = m.Pattern
	}
	pats := func(ns []int) []string {
		out := []string{}
		for _, n := range ns {
			out = append(out, name[n])
		}
		slices.Sort(out)
		return out
	}
	c := canon{
		Visibility: e.Visibility.Value, VisSet: e.Visibility.Set,
		Class: e.Class.Value, ClassRules: pats(e.Class.Rules),
		MaxVisibility: e.MaxVisibility.Value, MaxVisRules: pats(e.MaxVisibility.Rules),
		PresignDirect: e.PresignDirect.Value, PresignRules: pats(e.PresignDirect.Rules),
		SignedTTL: e.SignedURLMaxTTL.Value, SignedRules: pats(e.SignedURLMaxTTL.Rules),
		CacheTTL: e.PublicCacheTTL.Value, CacheRules: pats(e.PublicCacheTTL.Rules),
		MaxBytes: e.MaxBytes.Value, MaxBytesRules: pats(e.MaxBytes.Rules),
		Matched: pats(matchedNums(e)),
		Allowed: map[string]bool{},
	}
	if len(e.Visibility.Rules) > 0 {
		c.VisWinner = name[e.Visibility.Rules[0]]
		c.VisOthers = pats(e.Visibility.Rules[1:])
	}
	for _, l := range e.AllowedTypes {
		c.AllowedTypeSets = append(c.AllowedTypeSets, name[l.Rule]+"="+strings.Join(l.Types, ","))
	}
	slices.Sort(c.AllowedTypeSets)
	for _, ct := range []string{"image/png", "image/gif", "text/plain", "text/html"} {
		c.Allowed[ct] = e.TypeAllowed(ct)
	}
	return c
}

func shuffleRules() []Rule {
	return append(example3(),
		Rule{Match: "public/**/x.txt", PresignDirect: bp(true), PublicCacheTTL: dp(10 * time.Minute), AllowedTypes: []string{"image/*", "text/plain"}},
		Rule{Match: "public/drafts/*", PresignDirect: bp(false), PublicCacheTTL: dp(0), AllowedTypes: []string{"image/png", "text/plain"}},
		Rule{Match: "**/c", PublicCacheTTL: dp(time.Hour), AllowedTypes: []string{"image/*"}},
		Rule{Match: "a/b/**", MaxBytes: 7, MaxVisibility: vp(backend.Public)},
		// Same rank and same value as rule 7 and rule 1 above: pins the tie-break.
		Rule{Match: "a/b/*", Visibility: vp(backend.Private)},
		Rule{Match: "public/**", MaxBytes: 3},
	)
}

func TestShuffleInvariant(t *testing.T) {
	rules := shuffleRules()
	base, warns, err := NewPolicy(DefaultAuto, rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings %q", warns)
	}
	keys := []string{"public/drafts/x.txt", "public/ids/a.png", "kyc/u1/scans/a.png", "a/b/c", "a/x/c", "a/b/z", "notes/t", "public/x.txt", "public/a/x.txt", "a/b/c/c"}
	want := map[string]canon{}
	for _, ks := range keys {
		want[ks] = canonOf(base.Evaluate(mustKey(t, ks)))
	}
	// The fixture must actually exercise the settings.
	d := want["public/drafts/x.txt"]
	if d.PresignDirect || len(d.PresignRules) != 2 || d.CacheTTL != 0 || len(d.CacheRules) != 2 ||
		!d.Allowed["image/png"] || d.Allowed["image/gif"] || !d.Allowed["text/plain"] || d.Allowed["text/html"] {
		t.Fatalf("fixture does not exercise ceilings: %+v", d)
	}
	if abc := want["a/b/c"]; abc.VisWinner != "a/b/*" || !reflect.DeepEqual(abc.VisOthers, []string{"a/*/c", "a/b/**"}) {
		t.Fatalf("a/b/c winner = %q others %v", abc.VisWinner, abc.VisOthers)
	}
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // seeded on purpose, the test must be reproducible
	for range 200 {
		sh := append([]Rule(nil), rules...)
		rng.Shuffle(len(sh), func(i, j int) { sh[i], sh[j] = sh[j], sh[i] })
		p, _, err := NewPolicy(DefaultAuto, sh)
		if err != nil {
			t.Fatal(err)
		}
		for _, ks := range keys {
			if got := canonOf(p.Evaluate(mustKey(t, ks))); !reflect.DeepEqual(got, want[ks]) {
				t.Fatalf("%s: %+v != %+v", ks, got, want[ks])
			}
		}
	}
}

func TestDefaultPolicy(t *testing.T) {
	e := DefaultPolicy().Evaluate(mustKey(t, "a/b"))
	if len(e.Matched) != 0 {
		t.Error("default policy matched")
	}
}
