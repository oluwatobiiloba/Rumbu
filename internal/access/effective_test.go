package access

import (
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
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
