package key

import (
	"errors"
	"testing"
)

func TestFromPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		wildcard string
		rawSet   bool
		want     string
		invalid  bool
	}{
		{"encoded slash equals slash", "a%2Fb", true, "a/b", false},
		{"plain slash", "a/b", true, "a/b", false},
		{"plain slash no rawpath", "a/b", false, "a/b", false},
		{"double encoded is literal", "%252F", true, "%2F", false},
		{"already decoded stays literal", "%2F", false, "%2F", false},
		{"encoded dot dot is invalid", "%2E%2E", true, "", true},
		{"bad escape", "a%zz", true, "", true},
		{"truncated escape", "a%2", true, "", true},
		{"plus stays plus", "a+b", true, "a+b", false},
		{"empty", "", false, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			k, err := FromPath(tt.wildcard, tt.rawSet)
			if tt.invalid {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("err = %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil || k.Raw() != tt.want {
				t.Fatalf("got %q, %v; want %q", k.Raw(), err, tt.want)
			}
		})
	}
}
