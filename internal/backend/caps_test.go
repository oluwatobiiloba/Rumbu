package backend_test

import (
	"slices"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

func TestPresets(t *testing.T) {
	t.Parallel()
	all := backend.Capabilities{ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, Presign: true}
	withPut := all
	withPut.ConditionalPut = true // R159: garage ignores a conditional PUT
	for name, want := range map[string]backend.Capabilities{
		"garage": all, "seaweedfs": withPut, "aws": withPut, "r2": withPut,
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
	if !slices.IsSorted(names) || len(names) != 6 {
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
	if c != (backend.Capabilities{ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalPut: true, Presign: true}) {
		t.Errorf("c = %+v", c)
	}
}
