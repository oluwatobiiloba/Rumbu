//go:build compat

package compat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/backendtest"
	s3drv "github.com/oluwatobiiloba/rumbufs/internal/backend/s3"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func newDriver(t *testing.T, target string) *s3drv.Driver {
	t.Helper()
	return newDriverAs(t, target, "")
}

// newDriverAs uses the credential in <id>ACCESS_KEY and <id>SECRET_KEY.
func newDriverAs(t *testing.T, target, id string) *s3drv.Driver {
	t.Helper()
	caps, _ := backend.Preset(target) // the target names are provider presets
	d, err := s3drv.New(s3drv.Config{
		Caps:            caps,
		Endpoint:        env(t, target, "ENDPOINT"),
		Region:          env(t, target, "REGION"),
		Bucket:          env(t, target, "BUCKET"),
		PathStyle:       true,
		AccessKeyID:     env(t, target, id+"ACCESS_KEY"),
		SecretAccessKey: env(t, target, id+"SECRET_KEY"),
	})
	if err != nil {
		t.Fatalf("new driver: %v", err)
	}
	return d
}

// TestBackendConformance runs every backendtest case on every target. Each
// case is reported under its own name; a case whose capability the preset
// lacks is skipped by RunCase and reported as unsupported.
func TestBackendConformance(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			for _, c := range backendtest.Cases() {
				t.Run(c.Name, func(t *testing.T) {
					rec(t, target, c.Name, c.Capability)
					backendtest.RunCaseIn(t, c, os.Getenv("RUMBUFS_COMPAT_RUN_PREFIX"), func(t *testing.T) backend.Backend { return newDriver(t, target) })
				})
			}
		})
	}
}

// TestBackendAbortMultipartLeavesNoUpload extends BE-AbortMultipart: after an
// abort the backend lists no upload for the key.
func TestBackendAbortMultipartLeavesNoUpload(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			d := newDriver(t, target)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			k, err := key.Parse(testKey(t, "betest-abortlist/"+newUUID(t)))
			if err != nil {
				t.Fatal(err)
			}
			id, err := d.CreateMultipart(ctx, k, backend.PutOptions{})
			if err != nil {
				t.Fatalf("CreateMultipart: %v", err)
			}
			t.Cleanup(func() {
				c, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				_ = d.AbortMultipart(c, k, id) // already aborted on success
			})
			part := bytes.Repeat([]byte{7}, 5<<20)
			if _, err := d.UploadPart(ctx, k, id, 1, bytes.NewReader(part), int64(len(part))); err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			if err := d.AbortMultipart(ctx, k, id); err != nil {
				t.Fatalf("AbortMultipart: %v", err)
			}
			out, err := sdkClient(t, target).ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
				Bucket: aws.String(env(t, target, "BUCKET")),
				Prefix: aws.String(k.Raw()),
			})
			if err != nil {
				t.Fatalf("ListMultipartUploads: %v", err)
			}
			for _, u := range out.Uploads {
				if aws.ToString(u.Key) == k.Raw() {
					t.Errorf("upload %s still listed after abort", aws.ToString(u.UploadId))
				}
			}
		})
	}
}

// TestBackendEmptyMetadataValue records, without asserting, how each backend
// treats the empty rumbufs-id value that backend.Meta.Encode writes.
func TestBackendEmptyMetadataValue(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			d := newDriver(t, target)
			ctx := context.Background()
			k, err := key.Parse(testKey(t, "betest-emptymeta/"+newUUID(t)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = d.Delete(context.Background(), k) })
			info, err := d.Put(ctx, k, strings.NewReader("x"), 1, backend.PutOptions{
				Metadata: backend.Meta{Visibility: backend.Private}.Encode(),
			})
			if err != nil {
				t.Logf("OBSERVED %s: empty rumbufs-id rejected: %v", target, err)
				return
			}
			id, present := info.Metadata["rumbufs-id"]
			t.Logf("OBSERVED %s: empty rumbufs-id accepted; read back present=%v value=%q", target, present, id)
		})
	}
}

// TestS4BKeyRoundTrip covers ADR 0008 Consequences (S4-B1 to B3). It is
// reported as S4-B.
func TestS4BKeyRoundTrip(t *testing.T) {
	// The two long keys are filled up to 1,024 bytes in all, base included.
	keysFor := func(base string) []string {
		fill := 1024 - len(base)
		return []string{"a//b", "/a", "a%2Fb", strings.Repeat("a", fill), strings.Repeat("é", fill/2) + strings.Repeat("a", fill%2), "café",
			".rumbufs/x", "a/", "...", ".a", "a..b", ".rumbufs", "%2E"}
	}
	// Garage (LMDB, 511-byte keys) and SeaweedFS (255-byte path segments)
	// refuse the two 1,024-byte keys. Their outcome is recorded, not asserted;
	// every other key must round-trip.
	isLong := func(raw string) bool { return len(raw) > 500 }
	// refusal is the exact error observed for each target; anything else on a
	// long key fails the test.
	refusal := map[string]struct {
		kind  error
		cause string
	}{
		"garage":    {backend.ErrUnavailable, "ServiceUnavailable"},
		"seaweedfs": {backend.ErrBackend, "KeyTooLongError"},
	}
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			rec(t, target, "S4-B", "")
			d := newDriver(t, target)
			sdk := sdkClient(t, target)
			bucket := env(t, target, "BUCKET")
			ctx := context.Background()
			base := testKey(t, "s4b-"+newUUID(t)+"/")
			for i, raw := range keysFor(base) {
				full := base + raw
				name := raw
				if len(name) > 20 {
					name = name[:20] + "..."
				}
				t.Run(strings.ReplaceAll(name, "/", "_")+"#"+string(rune('a'+i)), func(t *testing.T) {
					k, err := key.Parse(full)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = d.Delete(context.Background(), k) })
					want := []byte("payload-" + newUUID(t))
					if _, err := d.Put(ctx, k, bytes.NewReader(want), int64(len(want)), backend.PutOptions{}); err != nil {
						var be *backend.Error
						want, known := refusal[target]
						if isLong(raw) && known && errors.As(err, &be) && errors.Is(be.Kind, want.kind) && be.Cause == want.cause {
							t.Logf("OBSERVED %s: %d-byte key refused by the backend: %v", target, len(raw), err)
							return
						}
						t.Fatalf("Put: %v", err)
					}
					// The stored name must be byte-identical to the key.
					list, err := sdk.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String(full)})
					if err != nil {
						t.Fatalf("list: %v", err)
					}
					found := false
					for _, o := range list.Contents {
						if aws.ToString(o.Key) == full {
							found = true
						}
					}
					if !found {
						t.Errorf("key not listed under its exact name")
					}
					got, err := d.Get(ctx, k, backend.GetOptions{})
					if err != nil {
						t.Fatalf("Get: %v", err)
					}
					var buf bytes.Buffer
					_, copyErr := io.Copy(&buf, got.Body)
					_ = got.Body.Close()
					if copyErr != nil {
						t.Fatalf("read: %v", copyErr)
					}
					if !bytes.Equal(buf.Bytes(), want) {
						t.Errorf("body differs")
					}
					if err := d.Delete(ctx, k); err != nil {
						t.Fatalf("Delete: %v", err)
					}
					if _, err := d.Head(ctx, k, backend.Conditions{}); !errors.Is(err, backend.ErrNotFound) {
						t.Errorf("Head after Delete: %v, want ErrNotFound", err)
					}
				})
			}
		})
	}
}

// TestS4BNFCvsNFDObservation records, without asserting, whether a backend
// keeps NFC and NFD "café" as two objects. RumbuFS itself refuses NFD. It is
// reported as S4-NFC.
func TestS4BNFCvsNFDObservation(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			rec(t, target, "S4-NFC", "")
			sdk := sdkClient(t, target)
			bucket := aws.String(env(t, target, "BUCKET"))
			ctx := context.Background()
			base := testKey(t, "s4b-nf-"+newUUID(t)+"/")
			nfc, nfd := base+"caf\u00e9", base+"cafe\u0301"
			for _, k := range []string{nfc, nfd} {
				t.Cleanup(func() {
					_, _ = sdk.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: bucket, Key: aws.String(k)})
				})
				if _, err := sdk.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: aws.String(k), Body: strings.NewReader("x")}); err != nil {
					observe(t, target, "S4-NFC", "", "put refused: "+errKind(err))
					return
				}
			}
			list, err := sdk.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: bucket, Prefix: aws.String(base)})
			if err != nil {
				observe(t, target, "S4-NFC", "", "list failed: "+errKind(err))
				return
			}
			observe(t, target, "S4-NFC", "", fmt.Sprintf("NFC and NFD stored as %d object(s)", len(list.Contents)))
		})
	}
}
