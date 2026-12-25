//go:build compat

package compat

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// openUploads counts the open multipart uploads under a prefix with the SDK.
func (e *httpEnv) openUploads(t *testing.T, prefix string) (n int) {
	t.Helper()
	l, err := e.sdk.ListMultipartUploads(opCtx(t), &s3.ListMultipartUploadsInput{Bucket: aws.String(e.bucket), Prefix: aws.String(prefix)})
	if err != nil {
		t.Fatalf("listing the open uploads: %s", errKind(err))
	}
	for _, u := range l.Uploads {
		if strings.HasPrefix(aws.ToString(u.Key), prefix) {
			n++
		}
	}
	return n
}

// waitUploads polls until want multipart uploads are open under prefix.
func (e *httpEnv) waitUploads(t *testing.T, prefix string, want int) bool {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(300 * time.Millisecond) {
		if e.openUploads(t, prefix) == want {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// httpDisconnect: a client that goes away in the middle of an upload leaves
// neither an object nor parts, through the API and through intake.
func httpDisconnect(t *testing.T, e *httpEnv) {
	base := testKey(t, "disconnect-"+newUUID(t)+"/")
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/upload-tokens", jsonHdr, e.jsonBody(t, map[string]any{"prefix": base + "intake/"}))
	e.want(t, "mint", r, http.StatusOK)

	for _, c := range []struct{ name, prefix, request string }{
		{"proxied PUT", base + "put/", "PUT " + e.objectPath(base+"put/a") + " HTTP/1.1\r\nAuthorization: Bearer " + e.srv.fullKey},
		{"intake", base + "intake/", "POST /v1/u/" + decode[uploadToken](t, r).Token + " HTTP/1.1"},
	} {
		// The client declares 40 MiB and goes away after 24 MiB: three parts.
		conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.base, "http://"))
		if err != nil {
			t.Fatal("cannot connect to the server")
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
		_, err = fmt.Fprintf(conn, "%s\r\nHost: rumbufs\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n%s", c.request, 40<<20, payload(24<<20))
		if err != nil {
			_ = conn.Close()
			t.Fatalf("%s: sending the first parts failed", c.name)
		}
		opened := e.waitUploads(t, c.prefix, 1)
		_ = conn.Close()
		if !opened {
			t.Errorf("%s: no multipart upload was open before the client went away", c.name)
			continue
		}
		if !e.waitUploads(t, c.prefix, 0) {
			t.Errorf("%s: the multipart upload is still open", c.name)
		}
		if keys := e.storedUnder(t, c.prefix); len(keys) != 0 {
			sweep(t, e.target, keys...)
			t.Errorf("%s: %d objects are stored", c.name, len(keys))
		}
	}
}
