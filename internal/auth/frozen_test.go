package auth

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenKeyForms holds the two forms of an API key and the scope names.
// The stored form sits in the operators' config, so it must keep verifying.
func TestFrozenKeyForms(t *testing.T) {
	apiKey, stored, err := Generate(bytes.NewReader(bytes.Repeat([]byte{0x5a}, 40)))
	if err != nil {
		t.Fatal(err)
	}
	// Not in the list: a scanner would take the key for a real one.
	if !regexp.MustCompile(`^rmb_[a-z2-7]{12}_[a-z2-7]{52}$`).MatchString(apiKey) {
		t.Error("the API key has another form")
	}
	lines := []string{"stored " + stored}
	for _, s := range []Scope{ObjectsRead, ObjectsWrite, ObjectsDelete, AccessWrite} {
		if got, ok := ParseScope(string(s)); !ok || got != s {
			t.Errorf("scope %q is not accepted", s)
		}
		lines = append(lines, "scope "+string(s))
	}
	id, hash, err := ParseStored(stored)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier([]Entry{{ID: id, Hash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	if _, keyID, ok := v.Verify("Bearer " + apiKey); !ok || keyID != strings.Split(apiKey, "_")[1] {
		t.Error("the stored form does not verify its key")
	}
	frozen.Check(t, "apikey", lines)
}
