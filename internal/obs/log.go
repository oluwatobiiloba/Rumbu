// Package obs provides the JSON application logger and Prometheus metrics.
package obs

import (
	"io"
	"log/slog"
	"sync"
)

// LineWriter serialises writes so that each Write call reaches the
// underlying writer whole and lines never interleave.
type LineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewLineWriter wraps w.
func NewLineWriter(w io.Writer) *LineWriter { return &LineWriter{w: w} }

// Write writes p to the underlying writer under a mutex.
func (l *LineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// NewLogger returns a JSON slog logger. A top-level "event" attribute is
// renamed "app_event", because audit lines own the top-level "event" field.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == "event" {
				a.Key = "app_event"
			}
			return a
		},
	}))
}
