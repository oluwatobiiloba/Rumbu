//go:build compat

package compat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type uploadToken struct {
	Token string `json:"token"`
}

type intakeReceipt struct {
	ObjectID  string `json:"object_id"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	Class     string `json:"classification"`
}

// storedUnder lists the keys under a prefix with the SDK.
func (e *httpEnv) storedUnder(t *testing.T, prefix string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	l, err := e.sdk.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(e.bucket), Prefix: aws.String(prefix)})
	if err != nil {
		t.Fatal("listing the intake prefix failed")
	}
	var out []string
	for _, o := range l.Contents {
		out = append(out, aws.ToString(o.Key))
	}
	return out
}

// httpIntake: files go in through an intake token with no API key and land
// private under generated keys; a refused one leaves nothing.
func httpIntake(t *testing.T, e *httpEnv) {
	prefix := testKey(t, "intake-"+newUUID(t)+"/")
	t.Cleanup(func() { sweep(t, e.target, e.storedUnder(t, prefix)...) })
	const limit = 10 << 20
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/upload-tokens", jsonHdr, e.jsonBody(t, map[string]any{
		"prefix": prefix, "max_bytes": limit, "types": []string{"image/png", "application/octet-stream"}, "ttl_seconds": 300,
	}))
	e.want(t, "mint", r, http.StatusOK)
	tok := decode[uploadToken](t, r).Token
	up := "/v1/u/" + tok
	octets := map[string]string{"Content-Type": "application/octet-stream"}
	png := map[string]string{"Content-Type": "image/png"}

	var seen []string
	for _, n := range []int{2048, limit} { // the second goes out in parts.
		data := payload(n)
		r := e.anonBody(t, http.MethodPost, up, octets, data)
		e.want(t, "upload", r, http.StatusCreated)
		sum := sha256.Sum256(data)
		if got := decode[intakeReceipt](t, r); got.SHA256 != hex.EncodeToString(sum[:]) || got.SizeBytes != int64(n) || got.Class != "pii" || got.ObjectID == "" {
			t.Errorf("%d bytes: the receipt does not describe the file", n)
		}
		keys := e.storedUnder(t, prefix)
		if len(keys) != len(seen)+1 {
			t.Fatalf("%d objects after upload %d", len(keys), len(seen)+1)
		}
		for _, k := range keys {
			if len(seen) == 0 || k != seen[0] {
				e.wantAccess(t, "intake object", k, "private", "pii", "default")
				if !bytes.Equal(e.getBody(t, k).body, data) {
					t.Errorf("%d bytes: the stored bytes differ", n)
				}
				seen = append(seen, k)
				break
			}
		}
	}

	e.wantProblem(t, "html as png", e.anonBody(t, http.MethodPost, up, png, []byte("<html><script>")), http.StatusUnsupportedMediaType, "unsupported_media_type")
	e.wantProblem(t, "over max_bytes", e.anonBody(t, http.MethodPost, up, octets, payload(limit+1)), http.StatusRequestEntityTooLarge, "payload_too_large")
	e.wantProblem(t, "as a download", e.anon(t, http.MethodGet, "/v1/d/"+tok, nil), http.StatusUnauthorized, "token_invalid")
	if n := len(e.storedUnder(t, prefix)); n != len(seen) {
		t.Errorf("%d objects after the refusals, want %d", n, len(seen))
	}
}
