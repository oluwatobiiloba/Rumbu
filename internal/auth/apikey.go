// Package auth implements RumbuFS API keys: generation, the stored hashed form,
// scopes and prefix limits (ADR 0015, section 4).
package auth

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Scope is a permission an API key can hold.
type Scope string

// The scopes a key can hold.
const (
	ObjectsRead   Scope = "objects:read"
	ObjectsWrite  Scope = "objects:write"
	ObjectsDelete Scope = "objects:delete"
	AccessWrite   Scope = "access:write"
)

// ParseScope returns the scope named s, or false if s is not a known scope.
func ParseScope(s string) (Scope, bool) {
	switch sc := Scope(s); sc {
	case ObjectsRead, ObjectsWrite, ObjectsDelete, AccessWrite:
		return sc, true
	}
	return "", false
}

const (
	keyPrefix = "rmb_"
	idLen     = 12
	secretLen = 52
	keyLen    = len(keyPrefix) + idLen + 1 + secretLen // 69
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// sum256 is the hash function; tests swap it to count calls.
var sum256 = sha256.Sum256

// Generate makes a new API key from rand. apiKey is shown once; stored is the
// form kept in config: <id>:sha256:<hex of sha256(secret text)>.
func Generate(rand io.Reader) (apiKey, stored string, err error) {
	idBytes := make([]byte, 8)
	if _, err = io.ReadFull(rand, idBytes); err != nil {
		return "", "", fmt.Errorf("auth: read random id: %w", err)
	}
	secretBytes := make([]byte, 32)
	if _, err = io.ReadFull(rand, secretBytes); err != nil {
		return "", "", fmt.Errorf("auth: read random secret: %w", err)
	}
	id := strings.ToLower(b32.EncodeToString(idBytes))[:idLen]
	secret := strings.ToLower(b32.EncodeToString(secretBytes))
	h := sum256([]byte(secret))
	return keyPrefix + id + "_" + secret, id + ":sha256:" + hex.EncodeToString(h[:]), nil
}

var errStored = errors.New("auth: malformed stored API key")

// ParseStored parses the stored form <id>:sha256:<hex>.
func ParseStored(s string) (id string, hash [32]byte, err error) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 || parts[1] != "sha256" || !validBase32(parts[0], idLen) ||
		len(parts[2]) != 64 || parts[2] != strings.ToLower(parts[2]) {
		return "", hash, errStored
	}
	if _, err := hex.Decode(hash[:], []byte(parts[2])); err != nil {
		return "", [32]byte{}, errStored
	}
	return parts[0], hash, nil
}

// validBase32 reports whether s has exactly n characters, all in a-z2-7.
func validBase32(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// parseKeyShape splits a presented key into id and secret, or reports false.
func parseKeyShape(tok string) (id, secret string, ok bool) {
	if len(tok) != keyLen || !strings.HasPrefix(tok, keyPrefix) || tok[len(keyPrefix)+idLen] != '_' {
		return "", "", false
	}
	id = tok[len(keyPrefix) : len(keyPrefix)+idLen]
	secret = tok[len(keyPrefix)+idLen+1:]
	if !validBase32(id, idLen) || !validBase32(secret, secretLen) {
		return "", "", false
	}
	return id, secret, true
}
