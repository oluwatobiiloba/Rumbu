package listing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func key32(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

var testBinding = Binding{Store: "files", Prefix: "a/", Delim: "/", Sort: "size", Order: "asc"}

func newCodec(t *testing.T, keys ...[]byte) *Codec {
	t.Helper()
	c, err := NewCodec(keys)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func signed(c *Codec, payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(payload)) + "." + enc.EncodeToString(c.mac(c.keys[0], []byte(payload)))
}

func TestNewCodecRejectsBadKeys(t *testing.T) {
	t.Parallel()
	if _, err := NewCodec(nil); err == nil {
		t.Error("no keys accepted")
	}
	if _, err := NewCodec([][]byte{make([]byte, 31)}); err == nil {
		t.Error("31-byte key accepted")
	}
}

func TestCursorRoundTrip(t *testing.T) {
	t.Parallel()
	c := newCodec(t, key32(1))
	pt := json.RawMessage(`[1,5,"a/x"]`)
	s, err := c.Encode(testBinding, pt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decode(s, testBinding)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(pt) {
		t.Fatalf("pt = %s, want %s", got, pt)
	}
}

func TestCursorTamper(t *testing.T) {
	t.Parallel()
	c := newCodec(t, key32(1))
	good, err := c.Encode(testBinding, json.RawMessage(`"tok"`))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	dot := strings.IndexByte(good, '.')
	base := `"store":"files","prefix":"a/","delim":"/","sort":"size","order":"asc","pt":"tok"`
	tests := []struct {
		name   string
		cursor string
		want   Binding
		reason string
	}{
		{"payload byte", flip(good, 2), testBinding, "mac"},
		{"mac byte", flip(good, dot+2), testBinding, "mac"},
		{"no dot", strings.ReplaceAll(good, ".", ""), testBinding, "split"},
		{"two dots", good + ".x", testBinding, "split"},
		{"bad base64 payload", "!!!." + good[dot+1:], testBinding, "split"},
		{"bad base64 mac", good[:dot] + ".!!!", testBinding, "split"},
		{"too long", strings.Repeat("a", 4097), testBinding, "length"},
		{"extra member", signed(c, `{"v":1,`+base+`,"kid":"x"}`), testBinding, "json"},
		{"not json", signed(c, `nope`), testBinding, "json"},
		{"trailing data", signed(c, `{"v":1,`+base+`}{}`), testBinding, "json"},
		{"version 2", signed(c, `{"v":2,`+base+`}`), testBinding, "version"},
	}
	for _, field := range []string{"Store", "Prefix", "Delim", "Sort", "Order"} {
		w := testBinding
		switch field {
		case "Store":
			w.Store = "other"
		case "Prefix":
			w.Prefix = "b/"
		case "Delim":
			w.Delim = ""
		case "Sort":
			w.Sort = "name"
		case "Order":
			w.Order = "desc"
		}
		tests = append(tests, struct {
			name   string
			cursor string
			want   Binding
			reason string
		}{"binding " + field, good, w, "binding"})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := c.Decode(tc.cursor, tc.want)
			if !errors.Is(err, ErrCursorInvalid) {
				t.Fatalf("err = %v, want ErrCursorInvalid", err)
			}
			if got := Reason(err); got != tc.reason {
				t.Fatalf("Reason = %q, want %q", got, tc.reason)
			}
			if strings.Contains(err.Error(), "tok") || strings.Contains(err.Error(), "a/") {
				t.Fatalf("error leaks content: %v", err)
			}
		})
	}
}

func TestCursorLengthCheckedBeforeHMAC(t *testing.T) {
	t.Parallel()
	c := newCodec(t, key32(1))
	n := 0
	c.onMAC = func() { n++ }
	if _, err := c.Decode(strings.Repeat("a", 4097), testBinding); Reason(err) != "length" {
		t.Fatalf("err = %v", err)
	}
	if n != 0 {
		t.Fatalf("HMAC computed %d times for an oversize cursor", n)
	}
	if _, err := c.Decode("aaa.bbb", testBinding); Reason(err) != "mac" {
		t.Fatalf("err = %v", err)
	}
	if n == 0 {
		t.Fatal("hook never fired")
	}
}

func TestCursorRotation(t *testing.T) {
	t.Parallel()
	k1, k2 := key32(1), key32(2)
	old := newCodec(t, k1)
	s, err := old.Encode(testBinding, json.RawMessage(`"t"`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newCodec(t, k2, k1).Decode(s, testBinding); err != nil {
		t.Fatalf("under [k2,k1]: %v", err)
	}
	_, err = newCodec(t, k2).Decode(s, testBinding)
	if !errors.Is(err, ErrCursorInvalid) || Reason(err) != "mac" {
		t.Fatalf("under [k2]: %v", err)
	}
}

func TestCursorWireForm(t *testing.T) {
	t.Parallel()
	c := newCodec(t, key32(1))
	s, err := c.Encode(testBinding, json.RawMessage(`"t"`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(s, ".") != 1 || strings.Contains(s, "=") {
		t.Fatalf("bad wire form %q", s)
	}
	p, _, _ := strings.Cut(s, ".")
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "kid") {
		t.Fatalf("payload has a kid: %s", raw)
	}
	want := hmac.New(sha256.New, key32(1))
	want.Write([]byte("rumbufs-cursor-v1\x00"))
	want.Write(raw)
	_, m, _ := strings.Cut(s, ".")
	_ = m
	if got := c.mac(key32(1), raw); !hmac.Equal(got, want.Sum(nil)) {
		t.Fatal("MAC is not HMAC-SHA256 over the domain tag and payload")
	}
}
