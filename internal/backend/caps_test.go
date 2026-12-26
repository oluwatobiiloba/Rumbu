package backend_test

import (
	"slices"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

func TestPresets(t *testing.T) {
	t.Parallel()
	all := backend.Capabilities{ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, Presign: true}
	withPut := all
	withPut.ConditionalPut = true // R159: garage ignores a conditional PUT
	garage, r2, aws := all, withPut, withPut
	garage.DoubleSlash, r2.DoubleSlash, aws.DoubleSlash, aws.LeadingSlash = true, true, true, true // R247
	for name, want := range map[string]backend.Capabilities{
		"garage": garage, "seaweedfs": withPut, "aws": aws, "r2": r2,
		"b2": {}, "gcs": {}, "custom": {},
	} {
		got, ok := backend.Preset(name)
		if !ok || got != want {
			t.Errorf("Preset(%q) = %+v, %v; want %+v, true", name, got, ok, want)
		}
	}
	if _, ok := backend.Preset("minio"); ok {
		t.Error("Preset(minio) must be unknown")
	}
	want := []string{"aws", "b2", "custom", "garage", "gcs", "r2", "seaweedfs"}
	if got := backend.PresetNames(); !slices.Equal(got, want) {
		t.Errorf("PresetNames() = %v, want %v", got, want)
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()
	names := backend.FlagNames()
	if !slices.IsSorted(names) || len(names) != 8 {
		t.Fatalf("FlagNames() = %v", names)
	}
	all, _ := backend.Preset("aws")
	c := all
	if !c.SetFlag("conditional_copy", false) {
		t.Fatal("SetFlag(conditional_copy) must be known")
	}
	for _, n := range names {
		v, known := c.Flag(n)
		if !known || v != (n != "conditional_copy") {
			t.Errorf("Flag(%q) = %v, %v", n, v, known)
		}
	}
	if c.SetFlag("nope", true) {
		t.Error("SetFlag(nope) must report unknown")
	}
	if _, known := c.Flag("nope"); known {
		t.Error("Flag(nope) must report unknown")
	}
	if c != (backend.Capabilities{ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalPut: true, Presign: true, LeadingSlash: true, DoubleSlash: true}) {
		t.Errorf("c = %+v", c)
	}
}

// TestKeepsApart: a name that the store may read as another one is refused on
// that store only, as a key and as a prefix (ADR 0008).
func TestKeepsApart(t *testing.T) {
	t.Parallel()
	none, lead, double := backend.Capabilities{}, backend.Capabilities{LeadingSlash: true}, backend.Capabilities{DoubleSlash: true}
	both := backend.Capabilities{LeadingSlash: true, DoubleSlash: true}
	for name, okOn := range map[string][]backend.Capabilities{
		"a/b": {none, lead, double, both}, "a/b/": {none, lead, double, both}, "a%2F%2Fb": {none, lead, double, both},
		"/a/b": {lead, both}, "/": {lead, both},
		"a//b": {double, both}, "a/b//": {double, both}, `a\b`: {double, both}, `\a`: {double, both}, `a\`: {double, both},
		"//a": {both}, `/a\b`: {both},
	} {
		k, err := key.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		p, err := key.ParsePrefix(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []backend.Capabilities{none, lead, double, both} {
			want := slices.Contains(okOn, c)
			if got := c.KeepsApart(k); got != want {
				t.Errorf("key %q, leading %v, double %v: %v, want %v", name, c.LeadingSlash, c.DoubleSlash, got, want)
			}
			if got := c.KeepsApart(p); got != want {
				t.Errorf("prefix %q, leading %v, double %v: %v, want %v", name, c.LeadingSlash, c.DoubleSlash, got, want)
			}
		}
	}
}
