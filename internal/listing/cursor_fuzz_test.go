package listing

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzDecodeCursor feeds Decode the text a client sends, and the contents a
// signed cursor could have. Nothing panics, a refusal is always
// ErrCursorInvalid with a reason and none of the text, only a signed cursor is
// accepted, and what Encode issues comes back unchanged.
func FuzzDecodeCursor(f *testing.F) {
	key := make([]byte, keyLen)
	c, err := NewCodec([][]byte{key})
	if err != nil {
		f.Fatal(err)
	}
	b := Binding{Store: "files", Prefix: "a/", Delim: "/"}
	const body = `{"v":1,"store":"files","prefix":"a/","delim":"/","sort":"","order":"","pt":`
	good, err := c.Encode(b, json.RawMessage(`"token"`))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good, "a/", "token", int64(1))
	forger, err := NewCodec([][]byte{[]byte(strings.Repeat("f", keyLen))})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed(forger, body+`"forged"}`), " a/", " name ", int64(2))
	f.Add(good[1:], "é<&>", `[0,1,"a"]`, int64(-1))
	f.Add(".", "", "", int64(0))
	f.Add("a.b", "a/", body+`"x"}`, int64(1<<62))
	f.Add("e30.e30", "a/", body+`[1,5,"k"]}`, int64(5))
	f.Add(strings.Repeat("a", maxCursorLen+1), "a/", body+`null} {}`, int64(5))
	f.Fuzz(func(t *testing.T, s, prefix, text string, n int64) {
		refused := func(err error) {
			t.Helper()
			if !errors.Is(err, ErrCursorInvalid) || Reason(err) == "" {
				t.Fatalf("refused with %v", err)
			}
			if len(s) > 16 && strings.Contains(err.Error(), s) {
				t.Fatalf("the error repeats the cursor: %v", err)
			}
		}
		// As sent: only the one signed cursor of this run is good. The last
		// character of each half has unused bits, so its text can vary.
		if pt, err := c.Decode(s, b); err != nil {
			refused(err)
		} else if string(pt) != `"token"` {
			t.Fatalf("a cursor nobody signed gave %s", pt)
		}

		// Any contents under a good signature.
		if len(text) < 2000 {
			pt, err := c.Decode(signed(c, text), b)
			if err != nil {
				refused(err)
			} else {
				decodePos(pt)
			}
		}

		// Issued: a provider token, and a position in a sorted list.
		if !utf8.ValidString(prefix) || !utf8.ValidString(text) {
			return
		}
		want := Binding{Store: "files", Prefix: prefix, Sort: "size", Order: "asc"}
		for _, v := range []any{text, []any{1, n, text}} {
			pt, err := marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			cur, err := c.Encode(want, pt)
			if errors.Is(err, ErrCursorTooLong) {
				continue
			}
			if err != nil || len(cur) > maxCursorLen {
				t.Fatalf("Encode gave %d bytes, %v", len(cur), err)
			}
			back, err := c.Decode(cur, want)
			if err != nil {
				t.Fatalf("own cursor: %v", err)
			}
			if _, list := v.([]any); list {
				if p, ok := decodePos(back); !ok || p.group != 1 || p.value != n || p.key != text {
					t.Fatalf("position %d %q came back as %+v %v", n, text, p, ok)
				}
			} else {
				var got string
				if err := json.Unmarshal(back, &got); err != nil || got != text {
					t.Fatalf("token %q came back as %q, %v", text, got, err)
				}
			}
			other := want
			other.Prefix += "x"
			if _, err := c.Decode(cur, other); Reason(err) != "binding" {
				t.Fatalf("taken for another prefix: %v", err)
			}
		}
	})
}
