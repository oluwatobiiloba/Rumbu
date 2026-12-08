package harness

import (
	"strings"
	"testing"
)

func TestRedactPresignedURL(t *testing.T) {
	const (
		accessKey = "AKIAEXAMPLEKEY12345"
		sig       = "deadbeefcafe0123456789abcdef"
		token     = "tok-SESSIONTOKEN-xyz"
	)
	RegisterSecret(accessKey)
	u := "https://s3.example.com/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=" + accessKey + "%2F20261208%2Fauto%2Fs3%2Faws4_request" +
		"&X-Amz-Security-Token=" + token +
		"&X-Amz-Signature=" + sig

	got := Redact(u)
	for _, leak := range []string{sig, accessKey, token} {
		if strings.Contains(got, leak) {
			t.Errorf("Redact leaked %q: %s", leak, got)
		}
	}
	for _, p := range []string{"X-Amz-Signature=", "X-Amz-Credential=", "X-Amz-Security-Token="} {
		if !strings.Contains(got, p+"[redacted]") {
			t.Errorf("want %s[redacted] in %s", p, got)
		}
	}
}

func TestRedactConfiguredSecret(t *testing.T) {
	const secret = "s3cr3t/with+chars=value"
	RegisterSecret(secret)
	got := Redact("auth failed using " + secret + " and again " + secret)
	if strings.Contains(got, secret) {
		t.Fatalf("secret leaked: %s", got)
	}
	if want := "auth failed using [redacted] and again [redacted]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRedactEscapedSecret(t *testing.T) {
	const secret = "abc/def+ghi"
	RegisterSecret(secret)
	if got := Redact("x=abc%2Fdef%2Bghi"); strings.Contains(got, "abc%2F") {
		t.Errorf("escaped secret leaked: %s", got)
	}
}
