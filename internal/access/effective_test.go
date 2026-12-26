package access

import (
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

func TestSourceString(t *testing.T) {
	if SourceDefault.String() != "default" || SourceRule.String() != "rule" || SourceObject.String() != "object" {
		t.Error("Source.String")
	}
}

func TestEffective(t *testing.T) {
	pol := func(def DefaultClass, rules ...Rule) *Policy {
		p, _, err := NewPolicy(def, rules)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	auto := DefaultPolicy()
	v2 := backend.DecodeMeta(map[string]string{"rumbufs-v": "2", "rumbufs-visibility": "public"})
	cases := []struct {
		name string
		p    *Policy
		key  string
		m    backend.Meta
		want Effective
	}{
		{"auto private", auto, "a/b", backend.Meta{}, Effective{backend.Private, backend.ClassPII, SourceDefault}},
		{"auto public", auto, "a/b", backend.Meta{Visibility: backend.Public}, Effective{backend.Public, backend.ClassNone, SourceDefault}},
		{"pii public generated", auto, "a/b", backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true}, Effective{backend.Public, backend.ClassPII, SourceObject}},
		{"pii public caller key", auto, "a/b", backend.Meta{Visibility: backend.Public, Class: backend.ClassPII}, Effective{backend.Private, backend.ClassPII, SourceObject}},
		{"public under sensitive rule", pol(DefaultAuto, Rule{Match: "k/**", Class: backend.ClassSensitive}), "k/x", backend.Meta{Visibility: backend.Public, KeyGenerated: true}, Effective{backend.Private, backend.ClassSensitive, SourceRule}},
		{"none under pii rule", pol(DefaultAuto, Rule{Match: "k/**", Class: backend.ClassPII}), "k/x", backend.Meta{Visibility: backend.Public, Class: backend.ClassNone, KeyGenerated: true}, Effective{backend.Public, backend.ClassPII, SourceRule}},
		{"stamp equals rule", pol(DefaultAuto, Rule{Match: "k/**", Class: backend.ClassPII}), "k/x", backend.Meta{Class: backend.ClassPII}, Effective{backend.Private, backend.ClassPII, SourceObject}},
		{"max private", pol(DefaultAuto, Rule{Match: "k/**", MaxVisibility: vp(backend.Private)}), "k/x", backend.Meta{Visibility: backend.Public}, Effective{backend.Private, backend.ClassPII, SourceDefault}},
		{"default pii public caller key", pol(DefaultPII), "a/b", backend.Meta{Visibility: backend.Public}, Effective{backend.Private, backend.ClassPII, SourceDefault}},
		{"default pii public generated", pol(DefaultPII), "a/b", backend.Meta{Visibility: backend.Public, KeyGenerated: true}, Effective{backend.Public, backend.ClassPII, SourceDefault}},
		{"default sensitive public", pol(DefaultSensitive), "a/b", backend.Meta{Visibility: backend.Public, KeyGenerated: true}, Effective{backend.Private, backend.ClassSensitive, SourceDefault}},
		{"default none private", pol(DefaultNone), "a/b", backend.Meta{}, Effective{backend.Private, backend.ClassNone, SourceDefault}},
		{"default internal public", pol(DefaultInternal), "a/b", backend.Meta{Visibility: backend.Public}, Effective{backend.Public, backend.ClassInternal, SourceDefault}},
		{"rumbufs-v 2", auto, "a/b", v2, Effective{backend.Private, backend.ClassSensitive, SourceObject}},
	}
	for _, c := range cases {
		if got := c.p.Effective(mustKey(t, c.key), c.m); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestExplainStampAgrees: ExplainStamp and Effective never disagree about what
// is served, over every combination of default class, rule and stamp.
func TestExplainStampAgrees(t *testing.T) {
	classes := []backend.Class{backend.ClassUnset, backend.ClassNone, backend.ClassInternal, backend.ClassPII, backend.ClassSensitive}
	reasons := map[error]int{}
	k := mustKey(t, "k/x")
	for _, def := range []DefaultClass{DefaultAuto, DefaultNone, DefaultInternal, DefaultPII, DefaultSensitive} {
		for _, rc := range classes {
			for _, ceiling := range []*backend.Visibility{nil, vp(backend.Private), vp(backend.Public)} {
				p := mustPolicy(t, def, Rule{Match: "k/**", Class: rc, MaxVisibility: ceiling, MaxBytes: 1})
				for _, vis := range []backend.Visibility{backend.Private, backend.Public} {
					for _, oc := range classes {
						for _, gen := range []bool{false, true} {
							m := backend.Meta{Visibility: vis, Class: oc, KeyGenerated: gen}
							want := p.Effective(k, m)
							got, stamped, block := p.ExplainStamp(k, m)
							if stamped != (vis == backend.Public) {
								t.Fatalf("%+v: stamped = %v", m, stamped)
							}
							if served := stamped && block == nil; served != (want.Visibility == backend.Public) {
								t.Fatalf("default %v, rule class %v, stamp %+v: served = %v, Effective says %+v", def, rc, m, served, want)
							}
							if block == nil && got != want {
								t.Fatalf("%+v: got %+v, Effective says %+v", m, got, want)
							}
							if block != nil {
								reasons[block]++
							}
						}
					}
				}
			}
		}
	}
	for _, want := range []error{ErrVisibilityAboveCeiling, ErrSensitiveCannotBePublic, ErrPublicPIINeedsOpaqueKey} {
		if reasons[want] == 0 {
			t.Errorf("no combination gave %v", want)
		}
	}
	if len(reasons) != 3 {
		t.Errorf("reasons = %v, want the three known ones", reasons)
	}
}
