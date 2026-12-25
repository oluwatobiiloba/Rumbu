package audit

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func fixed(ts time.Time) func() time.Time { return func() time.Time { return ts } }

func TestConfigLoadLineExact(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	l := NewLogger(&buf, "rumbufs-0", false, fixed(time.Date(2026, 12, 7, 14, 0, 0, 1, time.UTC)))
	l.Emit(Record{Event: EventConfigLoad, Outcome: OutcomeAllow, Actor: Actor{Type: "system", ID: "startup"}})
	want := `{"v":1,"ts":"2026-12-07T14:00:00.000000001Z","event":"config.load","outcome":"allow","actor":{"type":"system","id":"startup"},"replica":"rumbufs-0"}` + "\n"
	if buf.String() != want {
		t.Fatalf("got  %q\nwant %q", buf.String(), want)
	}
}

func TestTimestampNineDigits(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	l := NewLogger(&buf, "r", false, fixed(time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)))
	l.Emit(Record{Event: EventConfigLoad, Outcome: OutcomeAllow, Actor: Actor{Type: "system"}})
	if !strings.Contains(buf.String(), `"ts":"2026-12-07T14:00:00.000000000Z"`) {
		t.Fatalf("got %s", buf.String())
	}
}

func TestTimestampConvertsToUTC(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	loc := time.FixedZone("x", 3600)
	l := NewLogger(&buf, "r", false, fixed(time.Date(2026, 12, 7, 15, 0, 0, 5, loc)))
	l.Emit(Record{Event: EventConfigLoad, Outcome: OutcomeAllow, Actor: Actor{Type: "system"}})
	if !strings.Contains(buf.String(), `"ts":"2026-12-07T14:00:00.000000005Z"`) {
		t.Fatalf("got %s", buf.String())
	}
}

func TestRecordFieldOrder(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	l := NewLogger(&buf, "r", false, fixed(time.Unix(0, 0)))
	l.Emit(Record{
		Event: EventObjectWrite, Outcome: OutcomeError, Reason: "upload_mismatch",
		Actor: Actor{Type: "api_key", ID: "k"}, Store: "s", ObjectID: "o", KeyHMAC: "h",
		Class: "pii", Visibility: "private", RequestID: "q", ClientIP: "c", TokenID: "t",
	})
	dec := json.NewDecoder(&buf)
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"v", "ts", "event", "outcome", "reason", "actor", "store", "object_id", "key_hmac", "class", "visibility", "request_id", "replica", "client_ip", "token_id"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("got %v", keys)
	}
}

func TestClientIP(t *testing.T) {
	key.Init([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { key.Init(nil) })
	a := netip.MustParseAddr("10.0.0.1")
	hashed := NewLogger(&bytes.Buffer{}, "r", false, time.Now)
	if got, want := hashed.ClientIP(a), key.Sum("ip|10.0.0.1"); got != want || !strings.HasPrefix(got, "hmac:") {
		t.Fatalf("got %q want %q", got, want)
	}
	raw := NewLogger(&bytes.Buffer{}, "r", true, time.Now)
	if got := raw.ClientIP(a); got != "10.0.0.1" {
		t.Fatalf("got %q", got)
	}
	if got := raw.ClientIP(netip.MustParseAddr("2001:0DB8:0:0:0:0:0:1")); got != "2001:db8::1" {
		t.Fatalf("got %q", got)
	}
	// netip prints 4-in-6 addresses in mixed form, which RFC 5952 section 5 permits.
	if got := raw.ClientIP(netip.MustParseAddr("::ffff:0:1")); got != "::ffff:0.0.0.1" {
		t.Fatalf("got %q", got)
	}
}
