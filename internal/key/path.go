package key

import "strings"

// FromPath builds a Key from the router's wildcard. When rawPathSet is true
// the request had an escaped RawPath, so the router matched on it and the
// wildcard is still percent-encoded: it is decoded exactly once. Otherwise
// net/http already decoded the path once and the wildcard is used as it is, so
// %252F stays the literal text %2F.
func FromPath(wildcard string, rawPathSet bool) (Key, error) {
	if rawPathSet {
		dec, ok := unescape(wildcard)
		if !ok {
			return Key{}, invalid("bad percent-encoding")
		}
		wildcard = dec
	}
	return Parse(wildcard)
}

// unescape decodes %XX sequences once, as url.PathUnescape does ('+' stays a
// plus). This package may not import net/url.
func unescape(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, true
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b = append(b, s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		hi, lo := unhex(s[i+1]), unhex(s[i+2])
		if hi < 0 || lo < 0 {
			return "", false
		}
		b = append(b, uint8(hi&0xf)<<4|uint8(lo&0xf))
		i += 2
	}
	return string(b), true
}

func unhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
