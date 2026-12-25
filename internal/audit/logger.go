package audit

import (
	"encoding/json"
	"io"
	"net/netip"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Logger writes audit records, one line per Emit, in a single Write call.
type Logger struct {
	w       io.Writer
	replica string
	rawIP   bool
	now     func() time.Time
}

// NewLogger returns a Logger. w should serialise writes (obs.LineWriter).
func NewLogger(w io.Writer, replica string, rawIP bool, now func() time.Time) *Logger {
	return &Logger{w: w, replica: replica, rawIP: rawIP, now: now}
}

// Emit stamps v, ts and replica, then writes the record as one line.
func (l *Logger) Emit(r Record) {
	r.V = 1
	r.TS = l.now().UTC().Format(tsLayout)
	r.Replica = l.replica
	b, err := json.Marshal(r)
	if err != nil {
		return // Record holds only strings and an int; Marshal cannot fail.
	}
	_, _ = l.w.Write(append(b, '\n'))
}

// ClientIP returns the audit form of a client address: the keyed HMAC by
// default, or the plain RFC 5952 address when raw IPs are enabled.
func (l *Logger) ClientIP(a netip.Addr) string {
	if l.rawIP {
		return a.String()
	}
	return key.Sum("ip|" + a.String())
}
