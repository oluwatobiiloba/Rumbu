package frozen

import (
	"reflect"
	"slices"
	"testing"
)

func TestDiff(t *testing.T) {
	gone, added := diff([]string{"a 1", "b 1", "c 1"}, []string{"a 1", "b 2", "c 1", "d 1"})
	if !slices.Equal(gone, []string{"b 1"}) || !slices.Equal(added, []string{"b 2", "d 1"}) {
		t.Errorf("gone %v, added %v", gone, added)
	}
	if gone, added = diff([]string{"a", "b"}, []string{"b", "a"}); gone != nil || added != nil {
		t.Errorf("the same lines in another order: gone %v, added %v", gone, added)
	}
}

func TestJSONFields(t *testing.T) {
	type s struct {
		A string `json:"a"`
		B *int64 `json:"b,omitempty"`
	}
	if got, want := JSONFields("x.", reflect.TypeFor[s]()), []string{"x.a string", "x.b *int64 optional"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
