//go:build compat

package compat

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

var codeWord = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// errKind reduces an error to a short, safe description for a report or a
// test log: the HTTP status, the S3 error code word, or the backend kind. It
// never includes an error message, which can carry a key or an endpoint.
func errKind(err error) string {
	if err == nil {
		return "ok"
	}
	var parts []string
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		parts = append(parts, fmt.Sprintf("status=%d", re.HTTPStatusCode()))
	}
	var api smithy.APIError
	if errors.As(err, &api) && codeWord.MatchString(api.ErrorCode()) {
		parts = append(parts, "code="+api.ErrorCode())
	}
	for _, k := range []struct {
		kind error
		name string
	}{
		{backend.ErrNotFound, "not_found"}, {backend.ErrPreconditionFailed, "precondition_failed"},
		{backend.ErrUnavailable, "unavailable"}, {backend.ErrThrottled, "throttled"},
		{backend.ErrInvalidToken, "invalid_token"}, {backend.ErrUnverified, "unverified"},
		{backend.ErrBackend, "backend_error"},
	} {
		if errors.Is(err, k.kind) {
			parts = append(parts, "kind="+k.name)
			break
		}
	}
	if len(parts) == 0 {
		return "error"
	}
	return strings.Join(parts, ",")
}

// statusOf is the HTTP status of an SDK call: 200 on success, else the
// status of the failure, or 0 when the call never got a response.
func statusOf(err error) int {
	if err == nil {
		return 200
	}
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

// TestConditionalPutObservation is CPUT-OBS (C25): what the store answers to
// conditional writes.
func TestConditionalPutObservation(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			rec(t, target, "CPUT-OBS", "")
			sdk, bucket := sdkClient(t, target), aws.String(env(t, target, "BUCKET"))
			ctx := opCtx(t)
			raw := testKey(t, "cput/"+newUUID(t))
			sweep(t, target, raw)
			k := aws.String(raw)

			first, err := sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: k, Body: strings.NewReader("v1")})
			if err != nil {
				t.Fatalf("PutObject: %v", errKind(err))
			}
			_, err = sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: k, Body: strings.NewReader("v2"), IfNoneMatch: aws.String("*")})
			noneMatch := statusOf(err)

			// v1's ETag is stale once v2 is stored.
			if _, err := sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: k, Body: strings.NewReader("v3")}); err != nil {
				t.Fatalf("PutObject: %v", errKind(err))
			}
			_, err = sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: k, Body: strings.NewReader("v4"), IfMatch: first.ETag})
			staleMatch := statusOf(err)

			complete := 0
			up, err := sdk.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: bucket, Key: k})
			switch {
			case err != nil:
				complete = statusOf(err)
			default:
				part, perr := sdk.UploadPart(ctx, &s3.UploadPartInput{
					Bucket: bucket, Key: k, UploadId: up.UploadId, PartNumber: aws.Int32(1), Body: bytes.NewReader([]byte("part")),
				})
				if perr != nil {
					complete = statusOf(perr)
				} else {
					_, cerr := sdk.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
						Bucket: bucket, Key: k, UploadId: up.UploadId, IfNoneMatch: aws.String("*"),
						MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{ETag: part.ETag, PartNumber: aws.Int32(1)}}},
					})
					complete = statusOf(cerr)
				}
				_, _ = sdk.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: bucket, Key: k, UploadId: up.UploadId})
			}
			observe(t, target, "CPUT-OBS", "", fmt.Sprintf(
				"put_if_none_match_star=%d put_if_match_stale=%d complete_if_none_match_star=%d", noneMatch, staleMatch, complete))
		})
	}
}

// TestKeyLengthObservation is KEYLIM (R68): the largest single segment and
// the largest total key length a store accepts, up to RumbuFS's 1,024 bytes.
func TestKeyLengthObservation(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			rec(t, target, "KEYLIM", "")
			sdk, bucket := sdkClient(t, target), aws.String(env(t, target, "BUCKET"))
			ctx := opCtx(t)
			base := testKey(t, "keylim-"+newUUID(t)[:8]+"/")
			const maxKey = 1024

			accepts := func(raw string) bool {
				_, err := sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: aws.String(raw), Body: strings.NewReader("x")})
				if err != nil {
					return false
				}
				_, _ = sdk.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: aws.String(raw)})
				return true
			}
			segment := func(n int) string { return base + strings.Repeat("s", n) }
			total := func(n int) string { // n bytes in all, a "/" after every 200-byte segment
				b := make([]byte, n-len(base))
				for i := range b {
					b[i] = 't'
					if i%201 == 200 && i != len(b)-1 {
						b[i] = '/'
					}
				}
				return base + string(b)
			}
			largest := func(hi int, ok func(n int) bool) int {
				lo := 0
				for lo < hi {
					mid := (lo + hi + 1) / 2
					if ok(mid) {
						lo = mid
					} else {
						hi = mid - 1
					}
				}
				return lo
			}
			maxSegment := largest(maxKey-len(base), func(n int) bool { return accepts(segment(n)) })
			maxTotal := largest(maxKey, func(n int) bool { return n > len(base) && accepts(total(n)) })
			observe(t, target, "KEYLIM", "", fmt.Sprintf("base_len=%d max_segment=%d max_total=%d", len(base), maxSegment, maxTotal))
		})
	}
}
