//go:build compat

package compat

import (
	"context"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

var runPrefix = regexp.MustCompile(`^rp/[A-Za-z0-9][A-Za-z0-9_-]*/$`)

// validRunPrefix reports whether p names one run: it starts with rp/, ends with
// / and has a name in between.
func validRunPrefix(p string) bool { return runPrefix.MatchString(p) }

// sweepPrefix returns RUMBUFS_COMPAT_RUN_PREFIX after the safety checks, so a
// sweep can never reach outside one run.
func sweepPrefix(t *testing.T) string {
	t.Helper()
	p := os.Getenv("RUMBUFS_COMPAT_RUN_PREFIX")
	if !validRunPrefix(p) {
		t.Fatal("RUMBUFS_COMPAT_RUN_PREFIX must be rp/<run>/ for a sweep; refusing to list or delete")
	}
	return p
}

// TestSweepRunPrefix deletes everything under RUMBUFS_COMPAT_RUN_PREFIX on each
// target, then lists again and fails if anything remains. It runs only with
// RUMBUFS_COMPAT_SWEEP=1 and logs counts, never keys.
func TestSweepRunPrefix(t *testing.T) {
	if os.Getenv("RUMBUFS_COMPAT_SWEEP") != "1" {
		t.Skip("RUMBUFS_COMPAT_SWEEP is not 1")
	}
	prefix := sweepPrefix(t) // before any call
	pfx, err := key.ParsePrefix(prefix)
	if err != nil {
		t.Fatalf("the run prefix is not a valid prefix: %v", err)
	}
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			d := newDriver(t, target)
			sdk := sdkClient(t, target)
			bucket := aws.String(env(t, target, "BUCKET"))
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
			defer cancel()
			// listAll lists flat (no delimiter) under the run prefix only.
			listAll := func() []string {
				var keys []string
				token := ""
				for {
					page, err := d.List(ctx, backend.ListOptions{Prefix: pfx, Token: token, MaxKeys: 1000})
					if err != nil {
						t.Fatalf("list failed (%T)", err) // the message can hold the endpoint
					}
					for _, o := range page.Objects {
						keys = append(keys, o.Key)
					}
					if !page.Truncated {
						return keys
					}
					token = page.NextToken
				}
			}
			// Abort the open multipart uploads under the run prefix first.
			type upload struct{ key, id string }
			decode := func(s *string) string {
				raw, err := url.QueryUnescape(aws.ToString(s))
				if err != nil {
					t.Fatal("the store listed a name that cannot be decoded")
				}
				return raw
			}
			listUploads := func() []upload {
				var ups []upload
				var keyMarker, idMarker *string
				for {
					out, err := sdk.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: bucket, Prefix: aws.String(prefix), KeyMarker: keyMarker, UploadIdMarker: idMarker, EncodingType: types.EncodingTypeUrl})
					if err != nil {
						t.Fatalf("list uploads failed (%T)", err)
					}
					for _, u := range out.Uploads {
						ups = append(ups, upload{decode(u.Key), aws.ToString(u.UploadId)})
					}
					if !aws.ToBool(out.IsTruncated) {
						return ups
					}
					keyMarker, idMarker = aws.String(decode(out.NextKeyMarker)), out.NextUploadIdMarker
				}
			}
			ups := listUploads()
			aborted := 0
			for _, u := range ups {
				if !strings.HasPrefix(u.key, prefix) { // never touch an upload outside the run prefix
					t.Fatal("the store listed an upload outside the run prefix; stopping")
				}
				if _, err := sdk.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: bucket, Key: aws.String(u.key), UploadId: aws.String(u.id)}); err != nil {
					t.Errorf("abort failed for one upload (%T)", err)
					continue
				}
				aborted++
			}
			upsLeft := listUploads()
			t.Logf("sweep %s: uploads listed %d, aborted %d, remaining %d", target, len(ups), aborted, len(upsLeft))
			if len(upsLeft) != 0 {
				t.Errorf("%d uploads remain under the run prefix", len(upsLeft))
			}
			keys := listAll()
			deleted := 0
			for _, k := range keys {
				if !strings.HasPrefix(k, prefix) { // never delete outside the run prefix
					t.Fatal("the store listed a key outside the run prefix; stopping")
				}
				if _, err := sdk.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: aws.String(k)}); err != nil {
					t.Errorf("delete failed for one key (%T)", err)
					continue
				}
				deleted++
			}
			left := listAll()
			t.Logf("sweep %s: listed %d, deleted %d, remaining %d", target, len(keys), deleted, len(left))
			if len(left) != 0 {
				t.Errorf("%d keys remain under the run prefix", len(left))
			}
		})
	}
}
