package access

import (
	"errors"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

func mustPolicy(t testing.TB, def DefaultClass, rules ...Rule) *Policy {
	t.Helper()
	p, _, err := NewPolicy(def, rules)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckWriteRequest(t *testing.T) {
	pub := WriteRequest{Visibility: backend.Public, VisibilitySet: true}
	priv := WriteRequest{Visibility: backend.Private, VisibilitySet: true}
	defPublic := mustPolicy(t, DefaultAuto, Rule{Match: "public/**", Visibility: vp(backend.Public)})
	ceil := mustPolicy(t, DefaultAuto, Rule{Match: "k/**", MaxVisibility: vp(backend.Private)})
	cases := []struct {
		name string
		p    *Policy
		key  string
		req  WriteRequest
		may  bool
		want error
	}{
		{"no rules, no access:write", DefaultPolicy(), "a/b", pub, false, ErrAccessWriteNeeded},
		{"no rules, access:write", DefaultPolicy(), "a/b", pub, true, nil},
		{"public default, no access:write", defPublic, "public/x", pub, false, nil},
		{"public default, other key", defPublic, "a/x", pub, false, ErrAccessWriteNeeded},
		{"ceiling", ceil, "k/x", pub, true, ErrVisibilityAboveCeiling},
		{"ceiling, no access:write", ceil, "k/x", pub, false, ErrAccessWriteNeeded},
		{"private", ceil, "k/x", priv, false, nil},
		{"unset", DefaultPolicy(), "a/b", WriteRequest{}, false, nil},
	}
	for _, c := range cases {
		if got := c.p.CheckWriteRequest(mustKey(t, c.key), c.req, c.may); !errors.Is(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCheckContent(t *testing.T) {
	const mib = 1 << 20
	size := mustPolicy(t, DefaultAuto, Rule{Match: "k/**", MaxBytes: 5 * mib})
	img := mustPolicy(t, DefaultAuto, Rule{Match: "k/**", AllowedTypes: []string{"image/*"}})
	two := mustPolicy(t, DefaultAuto,
		Rule{Match: "k/**", AllowedTypes: []string{"image/*"}},
		Rule{Match: "k/a/**", AllowedTypes: []string{"image/png"}})
	cases := []struct {
		name string
		p    *Policy
		key  string
		size int64
		ct   string
		want error
	}{
		{"at limit", size, "k/x", 5 * mib, "a/b", nil},
		{"over limit", size, "k/x", 5*mib + 1, "a/b", ErrAboveMaxBytes},
		{"unknown size", size, "k/x", -1, "a/b", nil},
		{"other key", size, "z/x", 5*mib + 1, "a/b", nil},
		{"params", img, "k/x", 1, "image/png; charset=x", nil},
		{"case", img, "k/x", 1, "IMAGE/PNG", nil},
		{"html", img, "k/x", 1, "text/html", ErrTypeNotAllowed},
		{"two png", two, "k/a/x", 1, "image/png", nil},
		{"two gif", two, "k/a/x", 1, "image/gif", ErrTypeNotAllowed},
		{"no rules", DefaultPolicy(), "k/x", 1 << 40, "text/html", nil},
	}
	for _, c := range cases {
		if got := c.p.CheckContent(mustKey(t, c.key), c.size, c.ct); !errors.Is(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDecideWriteRules(t *testing.T) {
	pubReq := WriteRequest{Visibility: backend.Public, VisibilitySet: true}
	sens := mustPolicy(t, DefaultAuto, Rule{Match: "kyc/**", Class: backend.ClassSensitive})
	piiRule := mustPolicy(t, DefaultAuto, Rule{Match: "kyc/**", Class: backend.ClassPII})
	ex3 := mustPolicy(t, DefaultAuto,
		Rule{Match: "public/**", Visibility: vp(backend.Public)},
		Rule{Match: "public/ids/**", Class: backend.ClassPII})
	clamp := mustPolicy(t, DefaultAuto,
		Rule{Match: "public/**", Visibility: vp(backend.Public)},
		Rule{Match: "public/**", MaxVisibility: vp(backend.Private)})
	cases := []struct {
		name     string
		p        *Policy
		key      string
		existing *backend.Meta
		req      WriteRequest
		want     backend.Meta
		eff      Effective
		err      error
	}{
		{"1 nothing", DefaultPolicy(), "a/b", nil, WriteRequest{},
			backend.Meta{}, Effective{backend.Private, backend.ClassPII, SourceDefault}, nil},
		{"2 public caller key", DefaultPolicy(), "a/b", nil, pubReq,
			backend.Meta{Visibility: backend.Public}, Effective{backend.Public, backend.ClassNone, SourceDefault}, nil},
		{"3 public pii caller key", DefaultPolicy(), "a/b", nil,
			WriteRequest{Visibility: backend.Public, VisibilitySet: true, Class: backend.ClassPII}, backend.Meta{}, Effective{}, ErrPublicPIINeedsOpaqueKey},
		{"4 public pii generated", DefaultPolicy(), "a/b", nil,
			WriteRequest{Visibility: backend.Public, VisibilitySet: true, Class: backend.ClassPII, Generated: true},
			backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true}, Effective{backend.Public, backend.ClassPII, SourceObject}, nil},
		{"5 public sensitive rule", sens, "kyc/a", nil, pubReq, backend.Meta{}, Effective{}, ErrSensitiveCannotBePublic},
		{"6 lowered by stamp", DefaultPolicy(), "a/b", &backend.Meta{Class: backend.ClassPII},
			WriteRequest{Class: backend.ClassInternal}, backend.Meta{}, Effective{}, ErrClassCannotBeLowered},
		{"7 lowered by rule", piiRule, "kyc/a", nil, WriteRequest{Class: backend.ClassNone}, backend.Meta{}, Effective{}, ErrClassCannotBeLowered},
		{"8 inherit pii, never visibility", DefaultPolicy(), "a/b",
			&backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true}, WriteRequest{},
			backend.Meta{Class: backend.ClassPII}, Effective{backend.Private, backend.ClassPII, SourceObject}, nil},
		{"9 clamped, rule class stamped", ex3, "public/ids/a.png", nil, WriteRequest{},
			backend.Meta{Class: backend.ClassPII}, Effective{backend.Private, backend.ClassPII, SourceObject}, nil},
		{"9b generated key keeps public", ex3, "public/ids/a.png", nil, WriteRequest{Generated: true},
			backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true}, Effective{backend.Public, backend.ClassPII, SourceObject}, nil},
		{"10 clamped by ceiling", clamp, "public/x", nil, WriteRequest{},
			backend.Meta{}, Effective{backend.Private, backend.ClassPII, SourceDefault}, nil},
		{"10b explicit public over ceiling", clamp, "public/x", nil, pubReq, backend.Meta{}, Effective{}, ErrVisibilityAboveCeiling},
		{"11 filename public none", DefaultPolicy(), "a/b", nil,
			WriteRequest{Visibility: backend.Public, VisibilitySet: true, Filename: "a.png"},
			backend.Meta{Visibility: backend.Public, Filename: "a.png"}, Effective{backend.Public, backend.ClassNone, SourceDefault}, nil},
		{"11b filename private derived pii", DefaultPolicy(), "a/b", nil, WriteRequest{Filename: "a.png"},
			backend.Meta{}, Effective{backend.Private, backend.ClassPII, SourceDefault}, nil},
		{"12 default pii public caller key", mustPolicy(t, DefaultPII), "a/b", nil, pubReq, backend.Meta{}, Effective{}, ErrPublicPIINeedsOpaqueKey},
		{"13 lowered before sensitive", sens, "kyc/a", nil,
			WriteRequest{Visibility: backend.Public, VisibilitySet: true, Class: backend.ClassNone}, backend.Meta{}, Effective{}, ErrClassCannotBeLowered},
		{"14 private request beats rule default", ex3, "public/x", nil,
			WriteRequest{Visibility: backend.Private, VisibilitySet: true}, backend.Meta{}, Effective{backend.Private, backend.ClassPII, SourceDefault}, nil},
		{"15 generated recorded private", DefaultPolicy(), "a/b", nil, WriteRequest{Generated: true},
			backend.Meta{KeyGenerated: true}, Effective{backend.Private, backend.ClassPII, SourceDefault}, nil},
	}
	for _, c := range cases {
		got, eff, err := c.p.DecideWrite(mustKey(t, c.key), c.existing, c.req)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.err)
			continue
		}
		if err != nil {
			continue
		}
		if got != c.want || eff != c.eff {
			t.Errorf("%s: got %+v %+v, want %+v %+v", c.name, got, eff, c.want, c.eff)
		}
	}
}

func TestDecideCopy(t *testing.T) {
	kyc := mustPolicy(t, DefaultAuto,
		Rule{Match: "kyc/**", Class: backend.ClassSensitive},
		Rule{Match: "int/**", Class: backend.ClassInternal})
	cases := []struct {
		name string
		p    *Policy
		src  string
		sm   backend.Meta
		dst  string
		dm   *backend.Meta
		want backend.Meta
	}{
		{"stamped pii", DefaultPolicy(), "a/x", backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true, ID: "x"},
			"b/y", nil, backend.Meta{Class: backend.ClassPII}},
		{"C3 source rule class", kyc, "kyc/x", backend.Meta{}, "public/y", nil, backend.Meta{Class: backend.ClassSensitive}},
		{"dst stamp sensitive", DefaultPolicy(), "a/x", backend.Meta{Class: backend.ClassNone}, "b/y",
			&backend.Meta{Class: backend.ClassSensitive}, backend.Meta{Class: backend.ClassSensitive}},
		{"dst rule internal", kyc, "a/x", backend.Meta{}, "int/y", nil, backend.Meta{Class: backend.ClassInternal}},
		{"filename none", DefaultPolicy(), "a/x", backend.Meta{Class: backend.ClassNone, Filename: "f.txt"}, "b/y", nil,
			backend.Meta{Class: backend.ClassNone, Filename: "f.txt"}},
		{"filename internal", kyc, "a/x", backend.Meta{Filename: "f.txt"}, "int/y", nil,
			backend.Meta{Class: backend.ClassInternal, Filename: "f.txt"}},
		{"filename dropped pii", DefaultPolicy(), "a/x", backend.Meta{Class: backend.ClassPII, Filename: "f.txt"}, "b/y", nil,
			backend.Meta{Class: backend.ClassPII}},
		{"filename dropped derived pii", DefaultPolicy(), "a/x", backend.Meta{Filename: "f.txt"}, "b/y", nil, backend.Meta{}},
	}
	for _, c := range cases {
		got, eff := c.p.DecideCopy(mustKey(t, c.src), c.sm, mustKey(t, c.dst), c.dm)
		if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
		if eff != c.p.Effective(mustKey(t, c.dst), got) {
			t.Errorf("%s: effective %+v disagrees with Effective", c.name, eff)
		}
	}
}

func TestDecideFlip(t *testing.T) {
	pubC := AccessChange{Visibility: backend.Public, VisibilitySet: true}
	privC := AccessChange{Visibility: backend.Private, VisibilitySet: true}
	ceil := mustPolicy(t, DefaultAuto, Rule{Match: "k/**", MaxVisibility: vp(backend.Private)})
	rule := mustPolicy(t, DefaultAuto, Rule{Match: "k/**", Class: backend.ClassInternal})
	cases := []struct {
		name string
		p    *Policy
		key  string
		m    backend.Meta
		c    AccessChange
		want backend.Meta
		eff  Effective
		err  error
	}{
		{"unstamped to public", DefaultPolicy(), "a/b", backend.Meta{ID: "i", KeyGenerated: true}, pubC,
			backend.Meta{Visibility: backend.Public, ID: "i", KeyGenerated: true}, Effective{backend.Public, backend.ClassNone, SourceDefault}, nil},
		{"pii caller key", DefaultPolicy(), "a/b", backend.Meta{Class: backend.ClassPII}, pubC, backend.Meta{}, Effective{}, ErrPublicPIINeedsOpaqueKey},
		{"pii generated", DefaultPolicy(), "a/b", backend.Meta{Class: backend.ClassPII, KeyGenerated: true}, pubC,
			backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true}, Effective{backend.Public, backend.ClassPII, SourceObject}, nil},
		{"sensitive public", DefaultPolicy(), "a/b", backend.Meta{Class: backend.ClassSensitive}, pubC, backend.Meta{}, Effective{}, ErrSensitiveCannotBePublic},
		{"C9 raise public to sensitive", DefaultPolicy(), "a/b", backend.Meta{Visibility: backend.Public},
			AccessChange{Class: backend.ClassSensitive}, backend.Meta{}, Effective{}, ErrSensitiveCannotBePublic},
		{"raise public to sensitive with private", DefaultPolicy(), "a/b", backend.Meta{Visibility: backend.Public},
			AccessChange{Visibility: backend.Private, VisibilitySet: true, Class: backend.ClassSensitive},
			backend.Meta{Class: backend.ClassSensitive}, Effective{backend.Private, backend.ClassSensitive, SourceObject}, nil},
		{"lowering", DefaultPolicy(), "a/b", backend.Meta{Class: backend.ClassPII}, AccessChange{Class: backend.ClassNone}, backend.Meta{}, Effective{}, ErrClassCannotBeLowered},
		{"ceiling", ceil, "k/x", backend.Meta{}, pubC, backend.Meta{}, Effective{}, ErrVisibilityAboveCeiling},
		{"stamped none to private keeps filename", DefaultPolicy(), "a/b",
			backend.Meta{Visibility: backend.Public, Class: backend.ClassNone, Filename: "f.txt"}, privC,
			backend.Meta{Class: backend.ClassNone, Filename: "f.txt"}, Effective{backend.Private, backend.ClassNone, SourceObject}, nil},
		{"public unstamped to private drops filename", DefaultPolicy(), "a/b",
			backend.Meta{Visibility: backend.Public, Filename: "f.txt"}, privC,
			backend.Meta{}, Effective{backend.Private, backend.ClassPII, SourceDefault}, nil},
		{"rule class stamped", rule, "k/x", backend.Meta{ID: "i"}, AccessChange{},
			backend.Meta{Class: backend.ClassInternal, ID: "i"}, Effective{backend.Private, backend.ClassInternal, SourceObject}, nil},
		{"a stale public, ceiling, no visibility", ceil, "k/x", backend.Meta{Visibility: backend.Public}, AccessChange{Class: backend.ClassInternal},
			backend.Meta{}, Effective{}, ErrVisibilityAboveCeiling},
		{"b stale public, ceiling, private", ceil, "k/x", backend.Meta{Visibility: backend.Public}, AccessChange{Visibility: backend.Private, VisibilitySet: true, Class: backend.ClassInternal},
			backend.Meta{Class: backend.ClassInternal}, Effective{backend.Private, backend.ClassInternal, SourceObject}, nil},
		{"c hand-stamped public pii caller key", DefaultPolicy(), "a/b", backend.Meta{Visibility: backend.Public, Class: backend.ClassPII}, AccessChange{Class: backend.ClassPII},
			backend.Meta{}, Effective{}, ErrPublicPIINeedsOpaqueKey},
	}
	for _, c := range cases {
		got, eff, err := c.p.DecideFlip(mustKey(t, c.key), c.m, c.c)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.err)
			continue
		}
		if err != nil {
			continue
		}
		if got != c.want || eff != c.eff {
			t.Errorf("%s: got %+v %+v, want %+v %+v", c.name, got, eff, c.want, c.eff)
		}
	}
}

func TestPublicHeaders(t *testing.T) {
	ttl := func(d time.Duration) *Policy {
		return mustPolicy(t, DefaultAuto, Rule{Match: "k/**", PublicCacheTTL: dp(d)})
	}
	none := Effective{Visibility: backend.Public, Class: backend.ClassNone}
	pii := Effective{Visibility: backend.Public, Class: backend.ClassPII}
	internal := Effective{Visibility: backend.Public, Class: backend.ClassInternal}
	cases := []struct {
		name string
		p    *Policy
		eff  Effective
		ct   string
		fn   string
		want PublicServe
	}{
		{"none png no ttl", DefaultPolicy(), none, "image/png", "", PublicServe{"inline", "no-store", false}},
		{"none ttl", ttl(10 * time.Minute), none, "image/png", "", PublicServe{"inline", "public, max-age=600", false}},
		{"pii ttl", ttl(10 * time.Minute), pii, "image/png", "a.png", PublicServe{"inline", "private, max-age=600", true}},
		{"pii svg", ttl(10 * time.Minute), pii, "image/svg+xml", "", PublicServe{"attachment", "private, max-age=600", true}},
		{"internal html filename", DefaultPolicy(), internal, "text/html", "r.html", PublicServe{"attachment; filename*=UTF-8''r.html", "no-store", false}},
		{"internal ttl", ttl(time.Minute), internal, "text/html", "", PublicServe{"attachment", "private, max-age=60", false}},
		{"pii no filename", DefaultPolicy(), pii, "application/pdf", "r.pdf", PublicServe{"attachment", "no-store", true}},
		{"ttl zero", ttl(0), none, "IMAGE/JPEG; x=y", "", PublicServe{"inline", "no-store", false}},
		{"none pdf filename", DefaultPolicy(), none, "application/pdf", "r.pdf", PublicServe{"attachment; filename*=UTF-8''r.pdf", "no-store", false}},
	}
	for _, c := range cases {
		if got := c.p.PublicHeaders(mustKey(t, "k/x"), c.eff, c.ct, c.fn); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestCheckPresign(t *testing.T) {
	yes, no := true, false
	k := mustKey(t, "a/b")
	classes := []backend.Class{backend.ClassUnset, backend.ClassNone, backend.ClassInternal, backend.ClassPII, backend.ClassSensitive, backend.ClassSensitive + 1}
	for _, tc := range []struct {
		name     string
		rules    []Rule
		get, put int // how many classes from none upwards are allowed.
	}{
		{"no rule", nil, 1, 3},
		{"presign_direct true loosens nothing", []Rule{{Match: "a/**", PresignDirect: &yes}}, 1, 3},
		{"presign_direct false", []Rule{{Match: "a/**", PresignDirect: &no}}, 0, 0},
		{"one false is enough", []Rule{{Match: "a/**", PresignDirect: &yes}, {Match: "**", PresignDirect: &no}}, 0, 0},
		{"a rule elsewhere", []Rule{{Match: "c/**", PresignDirect: &no}}, 1, 3},
	} {
		p, _, err := NewPolicy(DefaultAuto, tc.rules)
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range classes {
			for upload, n := range map[bool]int{false: tc.get, true: tc.put} {
				want := i >= 1 && i <= n
				if err := p.CheckPresign(k, c, upload); (err == nil) != want || (err != nil && !errors.Is(err, ErrPresignNotAllowed)) {
					t.Errorf("%s: class %d, upload %v: %v", tc.name, c, upload, err)
				}
			}
		}
	}
}
