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
	key := "RUMBU_COMPAT_" + strings.ToUpper(target) + "_" + name
	v := os.Getenv(key)
	if v == "" {
		t.Fatalf("%s is not set", key)
	}
	return v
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

func TestSmoke(t *testing.T) {
	targets := os.Getenv("RUMBU_COMPAT_TARGETS")
	if targets == "" {
		t.Fatal("RUMBU_COMPAT_TARGETS is not set")
	}
	for _, target := range strings.Split(targets, ",") {
		target = strings.TrimSpace(target)
		t.Run(target, func(t *testing.T) {
			client := s3.New(s3.Options{
				BaseEndpoint: aws.String(env(t, target, "ENDPOINT")),
				Region:       env(t, target, "REGION"),
				Credentials: credentials.NewStaticCredentialsProvider(
					env(t, target, "ACCESS_KEY"), env(t, target, "SECRET_KEY"), ""),
				UsePathStyle:               true,
				RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
				ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
			})
			ctx := context.Background()
			bucket := aws.String(env(t, target, "BUCKET"))
			key := aws.String("smoke/" + newUUID(t))

			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:   bucket,
				Key:      key,
				Body:     strings.NewReader("hello"),
				Metadata: map[string]string{"rumbu-visibility": "private"},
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
			if got := head.Metadata["rumbu-visibility"]; got != "private" {
				t.Errorf("Metadata[rumbu-visibility] = %q, want private", got)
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
