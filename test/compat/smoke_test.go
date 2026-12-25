//go:build compat

package compat

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

func env(t *testing.T, target, name string) string {
	t.Helper()
	key := "RUMBUFS_COMPAT_" + strings.ToUpper(target) + "_" + name
	v := os.Getenv(key)
	if v == "" {
		t.Fatalf("%s is not set", key)
	}
	return v
}

// testKey returns name behind RUMBUFS_COMPAT_RUN_PREFIX when it is set, so runs
// against a shared bucket (AWS, R2) stay under one prefix that can be swept.
func testKey(t *testing.T, name string) string {
	t.Helper()
	return os.Getenv("RUMBUFS_COMPAT_RUN_PREFIX") + name
}

func newUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("uuid: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func isNotFound(err error) bool {
	var nf *types.NotFound
	if errors.As(err, &nf) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NotFound", "NoSuchKey":
			return true
		}
	}
	return false
}

// targetList returns the names in RUMBUFS_COMPAT_TARGETS.
func targetList(t *testing.T) []string {
	t.Helper()
	raw := os.Getenv("RUMBUFS_COMPAT_TARGETS")
	if raw == "" {
		t.Fatal("RUMBUFS_COMPAT_TARGETS is not set")
	}
	var out []string
	for _, target := range strings.Split(raw, ",") {
		out = append(out, strings.TrimSpace(target))
	}
	return out
}

// sdkClient builds a raw SDK client for a target (path-style, static keys).
func sdkClient(t *testing.T, target string) *s3.Client {
	t.Helper()
	return s3.New(s3.Options{
		BaseEndpoint: aws.String(env(t, target, "ENDPOINT")),
		Region:       env(t, target, "REGION"),
		Credentials: credentials.NewStaticCredentialsProvider(
			env(t, target, "ACCESS_KEY"), env(t, target, "SECRET_KEY"), ""),
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
}

func TestSmoke(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			client := sdkClient(t, target)
			ctx := context.Background()
			bucket := aws.String(env(t, target, "BUCKET"))
			key := aws.String(testKey(t, "smoke/"+newUUID(t)))
			// Deletes even when an assertion below stops the test early.
			t.Cleanup(func() {
				if _, err := client.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: bucket, Key: key}); err != nil {
					t.Errorf("cleanup DeleteObject: %v", err)
				}
			})

			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:   bucket,
				Key:      key,
				Body:     strings.NewReader("hello"),
				Metadata: map[string]string{"rumbufs-visibility": "private"},
			}); err != nil {
				t.Fatalf("PutObject: %v", err)
			}

			head, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key})
			if err != nil {
				t.Fatalf("HeadObject: %v", err)
			}
			if aws.ToInt64(head.ContentLength) != 5 {
				t.Errorf("ContentLength = %d, want 5", aws.ToInt64(head.ContentLength))
			}
			if got := head.Metadata["rumbufs-visibility"]; got != "private" {
				t.Errorf("Metadata[rumbufs-visibility] = %q, want private", got)
			}

			get, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key})
			if err != nil {
				t.Fatalf("GetObject: %v", err)
			}
			var buf bytes.Buffer
			_, copyErr := io.Copy(&buf, get.Body)
			if closeErr := get.Body.Close(); closeErr != nil {
				t.Errorf("close body: %v", closeErr)
			}
			if copyErr != nil {
				t.Fatalf("read body: %v", copyErr)
			}
			if buf.String() != "hello" {
				t.Errorf("body = %q, want hello", buf.String())
			}

			if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key}); err != nil {
				t.Fatalf("DeleteObject: %v", err)
			}
			if _, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key}); err == nil {
				t.Error("HeadObject after delete succeeded, want NotFound")
			} else if !isNotFound(err) {
				t.Errorf("HeadObject after delete: %v, want NotFound", err)
			}
		})
	}
}
