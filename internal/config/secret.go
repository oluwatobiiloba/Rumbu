package config

import (
	"fmt"
	"log/slog"
)

const redacted = "[redacted]"

// Secret holds secret bytes. Every way of printing it gives "[redacted]".
type Secret struct{ b []byte }

// Bytes returns the secret bytes. Callers must not log them.
func (s Secret) Bytes() []byte { return s.b }

// String returns "[redacted]".
func (Secret) String() string { return redacted }

// GoString returns "[redacted]".
func (Secret) GoString() string { return redacted }

// LogValue makes slog print "[redacted]".
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON returns the JSON string "[redacted]".
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// Format prints "[redacted]" for every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }
