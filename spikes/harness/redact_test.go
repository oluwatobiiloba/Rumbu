package harness

import (
	"encoding/json"
	"net/url"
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
	const escaped = "abc%2Fdef%2Bghi"
	got := Redact("x=" + escaped)
	if strings.Contains(got, escaped) {
		t.Errorf("full escaped secret leaked: %s", got)
	}
	if want := "x=[redacted]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRedactTable(t *testing.T) {
	const ak = "AKIATABLEKEY0000001"
	RegisterSecret(ak)
	cases := []struct{ name, in, want string }{
		{"xml SignatureProvided", "<SignatureProvided>abc123==</SignatureProvided>", "<SignatureProvided>[redacted]</SignatureProvided>"},
		{"xml StringToSign multiline", "<StringToSign>AWS4-HMAC\n2026\nxyz</StringToSign>", "<StringToSign>[redacted]</StringToSign>"},
		{"xml StringToSignBytes", "<StringToSignBytes>41 57 53</StringToSignBytes>", "<StringToSignBytes>[redacted]</StringToSignBytes>"},
		{"xml CanonicalRequest", "<CanonicalRequest>GET\n/k</CanonicalRequest>", "<CanonicalRequest>[redacted]</CanonicalRequest>"},
		{"xml CanonicalRequestBytes", "<CanonicalRequestBytes>47 45</CanonicalRequestBytes>", "<CanonicalRequestBytes>[redacted]</CanonicalRequestBytes>"},
		{"xml AWSAccessKeyId", "<AWSAccessKeyId>SOMEOTHERKEY</AWSAccessKeyId>", "<AWSAccessKeyId>[redacted]</AWSAccessKeyId>"},
		{"xml case-insensitive", "<signatureprovided>zzz</signatureprovided>", "<signatureprovided>[redacted]</signatureprovided>"},
		{"authorization v4", "Authorization: AWS4-HMAC-SHA256 Credential=OTHERKEY/20261208/auto/s3/aws4_request, SignedHeaders=host, Signature=0123abcd",
			"Authorization: AWS4-HMAC-SHA256 Credential=[redacted], SignedHeaders=host, Signature=[redacted]"},
		{"authorization v2", "Authorization: AWS OTHERKEY:c2lnbmF0dXJl=", "Authorization: AWS [redacted]"},
		{"goog params", "?X-Goog-Signature=beef&X-Goog-Credential=sa%40p.iam%2F2026&X-Goog-Date=1", "?X-Goog-Signature=[redacted]&X-Goog-Credential=[redacted]&X-Goog-Date=1"},
		{"v2 query", "?AWSAccessKeyId=OTHERKEY&Expires=1&Signature=a%2Bb%3D", "?AWSAccessKeyId=[redacted]&Expires=1&Signature=[redacted]"},
		{"lowercase param", "x-amz-signature=ff&X-AMZ-CREDENTIAL=k", "x-amz-signature=[redacted]&X-AMZ-CREDENTIAL=[redacted]"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Redact(c.in); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestRedactSecretEncodings(t *testing.T) {
	const secret = "ab/cd+ef=gh&ij"
	RegisterSecret(secret)
	cases := map[string]string{
		"raw":              secret,
		"query upper":      url.QueryEscape(secret),
		"query lower":      lowerPct(url.QueryEscape(secret)),
		"path upper":       url.PathEscape(secret),
		"path lower":       lowerPct(url.PathEscape(secret)),
		"json":             `ab\/cd+ef=gh&ij`,
		"json via marshal": func() string { b, _ := json.Marshal(secret); return string(b[1 : len(b)-1]) }(),
	}
	for name, enc := range cases {
		t.Run(name, func(t *testing.T) {
			got := Redact("key=" + enc + ";end")
			if want := "key=[redacted];end"; got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}
