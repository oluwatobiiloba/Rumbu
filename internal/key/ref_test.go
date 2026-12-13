package key

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
)

func TestRefRedaction(t *testing.T) {
	Init(nil)
	k, err := Parse("kyc/a.pdf")
	if err != nil {
		t.Fatal(err)
	}
	r := Ref{Store: "docs", Key: k}

	check := func(label string, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %q, want %q", label, got, want)
		}
		if strings.Contains(got, "kyc/a.pdf") {
			t.Errorf("%s leaks the key: %q", label, got)
		}
	}
	forms := func(v any, want string) {
		for _, f := range []string{"%v", "%s", "%q", "%+v", "%#v"} {
			got := fmt.Sprintf(f, v)
			check(f, strings.Trim(got, `"`), want)
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		check("json", strings.Trim(string(b), `"`), want)
		var sb strings.Builder
		slog.New(slog.NewJSONHandler(&sb, nil)).Info("x", "v", v)
		check("slog", sb.String(), sb.String())
		if !strings.Contains(sb.String(), `"v":"`+want+`"`) {
			t.Errorf("slog = %s, want v=%q", sb.String(), want)
		}
	}

	if got := Sum("docs:kyc/a.pdf"); got != "redacted" {
		t.Errorf("Sum before Init = %q", got)
	}
	forms(r, "redacted")
	forms(k, "redacted")

	Init([]byte("k"))
	want := Sum("docs:kyc/a.pdf")
	if !regexp.MustCompile(`^hmac:[0-9a-f]{32}$`).MatchString(want) {
		t.Fatalf("Sum = %q", want)
	}
	m := hmac.New(sha256.New, []byte("k"))
	m.Write([]byte("docs:kyc/a.pdf"))
	if exp := "hmac:" + hex.EncodeToString(m.Sum(nil))[:32]; want != exp {
		t.Errorf("Sum = %q, independent = %q", want, exp)
	}
	if r.HMAC() != want {
		t.Errorf("HMAC = %q", r.HMAC())
	}
	forms(r, want)
	forms(k, "redacted")

	Init([]byte("other"))
	if Sum("docs:kyc/a.pdf") == want {
		t.Error("Init did not replace the secret")
	}
	Init(nil)
}

func TestHasSecret(t *testing.T) {
	defer Init(nil)
	Init(nil)
	if HasSecret() {
		t.Error("HasSecret true with an empty secret")
	}
	Init([]byte("s"))
	if !HasSecret() {
		t.Error("HasSecret false after Init")
	}
}
