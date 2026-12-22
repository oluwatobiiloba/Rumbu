package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// RingKey is one key of a key ring.
type RingKey struct {
	ID  string
	Key Secret
}

// Ring is an ordered key ring. The first key signs; every key verifies.
type Ring []RingKey

// kidRE is the key ID rule of ADR 0012 section 2 (R183).
var kidRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// parseRing parses "kid:base64,kid:base64". Errors never contain entry text,
// because a malformed entry may be a raw secret.
func parseRing(s string) (Ring, error) {
	var ring Ring
	seen := map[string]bool{}
	for i, entry := range strings.Split(s, ",") {
		n := i + 1
		kid, enc, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("entry %d is not kid:base64", n)
		}
		if !kidRE.MatchString(kid) {
			return nil, fmt.Errorf("entry %d: kid must match %s", n, kidRE)
		}
		if seen[kid] {
			return nil, fmt.Errorf("entry %d: duplicate kid %q", n, kid)
		}
		seen[kid] = true
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, fmt.Errorf("entry %d: key is not standard base64", n)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("entry %d: key must decode to exactly 32 bytes", n)
		}
		ring = append(ring, RingKey{ID: kid, Key: Secret{b: raw}})
	}
	if len(ring) == 0 {
		return nil, errors.New("no keys")
	}
	return ring, nil
}
