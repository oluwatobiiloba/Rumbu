//go:build compat

package compat

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// TestS5HTTPUnseekableGuard documents why Put takes an io.ReadSeeker: over
// plain HTTP the SDK refuses an opaque reader (ADR 0013 section 6).
func TestS5HTTPUnseekableGuard(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			if !strings.HasPrefix(env(t, target, "ENDPOINT"), "http://") {
				t.Skip("guard applies to plain HTTP endpoints")
			}
			_, err := sdkClient(t, target).PutObject(context.Background(), &s3.PutObjectInput{
				Bucket: aws.String(env(t, target, "BUCKET")),
				Key:    aws.String(testKey(t, "s5-unseekable/"+newUUID(t))),
				Body:   struct{ io.Reader }{strings.NewReader("opaque")},
			})
			if err == nil {
				t.Fatal("PutObject with an opaque reader over HTTP succeeded, want an error")
			}
			if !strings.Contains(err.Error(), "not seekable") {
				t.Errorf("error = %v, want it to contain %q", err, "not seekable")
			}
		})
	}
}
