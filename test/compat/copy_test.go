//go:build compat

package compat

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

func newV7() string { return uuid.Must(uuid.NewV7()).String() }

// newTransfer returns the transfer service the server would build.
func newTransfer() *transfer.Service {
	l := transfer.DefaultLimits()
	return transfer.NewService(transfer.NewBudget(l, transfer.Hooks{}), l, newV7)
}

func mustKey(t *testing.T, raw string) key.Key {
	t.Helper()
	k, err := key.Parse(raw)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return k
}

func opCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// sweep deletes the raw keys when t ends.
func sweep(t *testing.T, target string, keys ...string) {
	t.Helper()
	sdk, bucket := sdkClient(t, target), aws.String(env(t, target, "BUCKET"))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for _, k := range keys {
			_, _ = sdk.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: aws.String(k)})
		}
	})
}

// needs skips the case when the target's preset lacks the capability.
func needs(t *testing.T, target, capability string) {
	t.Helper()
	if !hasFlag(target, capability) {
		t.Skipf("preset lacks %s", capability)
	}
}

// hasFlag reports whether the target's preset sets a capability flag.
func hasFlag(target, capability string) bool {
	caps, _ := backend.Preset(target)
	have, _ := caps.Flag(capability)
	return have
}

// sixHeaders is the full set of content headers a raw PUT can carry.
type sixHeaders struct {
	contentType, cacheControl, disposition, encoding, language, expires string
}

var fullHeaders = sixHeaders{
	contentType:  "application/x-compat",
	cacheControl: "max-age=3600",
	disposition:  `attachment; filename="x.bin"`,
	encoding:     "gzip",
	language:     "en",
	expires:      "Thu, 21 Oct 2038 07:28:00 GMT",
}

// rawPut writes body under raw with the SDK, so the object carries what the
// driver would not write itself. Expires is sent as given: the SDK's own
// field takes only a time.
func rawPut(ctx context.Context, sdk *s3.Client, bucket, raw string, h sixHeaders, meta map[string]string, body string) error {
	in := &s3.PutObjectInput{
		Bucket:             aws.String(bucket),
		Key:                aws.String(raw),
		Body:               strings.NewReader(body),
		Metadata:           meta,
		ContentType:        optional(h.contentType),
		CacheControl:       optional(h.cacheControl),
		ContentDisposition: optional(h.disposition),
		ContentEncoding:    optional(h.encoding),
		ContentLanguage:    optional(h.language),
	}
	var fns []func(*s3.Options)
	if h.expires != "" {
		fns = append(fns, func(o *s3.Options) {
			o.APIOptions = append(o.APIOptions, func(s *middleware.Stack) error {
				return smithyhttp.SetHeaderValue("Expires", h.expires)(s)
			})
		})
	}
	_, err := sdk.PutObject(ctx, in, fns...)
	return err
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return aws.String(s)
}

func ptr(s string) *string { return &s }

func readAll(t *testing.T, b backend.Backend, k key.Key) string {
	t.Helper()
	o, err := b.Get(opCtx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer func() { _ = o.Body.Close() }()
	data, err := io.ReadAll(o.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(data)
}

func TestCopyCases(t *testing.T) {
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			t.Run("CP-RESEND", func(t *testing.T) {
				rec(t, target, "CP-RESEND", "copy_replace_metadata")
				needs(t, target, "copy_replace_metadata")
				cpResend(t, target)
			})
			t.Run("CP-NEWKEY", func(t *testing.T) {
				rec(t, target, "CP-NEWKEY", "server_side_copy")
				needs(t, target, "server_side_copy")
				cpNewKey(t, target)
			})
			t.Run("CP-STALE", func(t *testing.T) {
				rec(t, target, "CP-STALE", "conditional_copy")
				needs(t, target, "conditional_copy")
				cpStale(t, target)
			})
			t.Run("CP-ATTRS", func(t *testing.T) {
				rec(t, target, "CP-ATTRS", "copy_replace_metadata")
				needs(t, target, "copy_replace_metadata")
				cpAttrs(t, target)
			})
		})
	}
}

// cpResend is the ADR 0011 section 2 case: a header patch resends the other
// headers exactly as the store returned them.
func cpResend(t *testing.T, target string) {
	d, sdk, bucket := newDriver(t, target), sdkClient(t, target), env(t, target, "BUCKET")
	ctx := opCtx(t)
	svc := newTransfer()

	raw := testKey(t, "cp-resend/"+newUUID(t)+"/six")
	sweep(t, target, raw)
	if err := rawPut(ctx, sdk, bucket, raw, fullHeaders, nil, "resend"); err != nil {
		t.Fatalf("put with six headers: %v", errKind(err))
	}
	k := mustKey(t, raw)
	before, err := d.Head(ctx, k, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	if _, err := svc.PatchHeaders(ctx, d, access.DefaultPolicy(), k, transfer.HeaderPatch{CacheControl: ptr("max-age=60")}); err != nil {
		t.Fatalf("PatchHeaders: %v", errKind(err))
	}
	after, err := d.Head(ctx, k, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head after patch: %v", err)
	}
	if after.CacheControl != "max-age=60" {
		t.Errorf("cache_control did not change")
	}
	for _, f := range []struct {
		name          string
		before, after string
	}{
		{"content_type", before.ContentType, after.ContentType},
		{"content_disposition", before.ContentDisposition, after.ContentDisposition},
		{"content_encoding", before.ContentEncoding, after.ContentEncoding},
		{"content_language", before.ContentLanguage, after.ContentLanguage},
		{"expires", before.Expires, after.Expires},
	} {
		if f.before != f.after {
			t.Errorf("%s changed by a cache_control patch", f.name)
		}
	}

	// Expires "0" is not an HTTP date; a store that accepts it must hand it
	// back unchanged through a patch.
	rawZero := testKey(t, "cp-resend/"+newUUID(t)+"/zero")
	sweep(t, target, rawZero)
	if err := rawPut(ctx, sdk, bucket, rawZero, sixHeaders{expires: "0"}, nil, "zero"); err != nil {
		observe(t, target, "CP-RESEND", "copy_replace_metadata", `six headers kept; PUT with Expires "0" refused: `+errKind(err))
		return
	}
	kz := mustKey(t, rawZero)
	zb, err := d.Head(ctx, kz, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head of the Expires 0 object: %v", err)
	}
	if _, err := svc.PatchHeaders(ctx, d, access.DefaultPolicy(), kz, transfer.HeaderPatch{CacheControl: ptr("max-age=60")}); err != nil {
		t.Fatalf(`PatchHeaders with Expires "0": %v`, errKind(err))
	}
	za, err := d.Head(ctx, kz, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head after patch: %v", err)
	}
	if za.Expires != zb.Expires {
		t.Errorf("Expires changed by a cache_control patch")
	}
	if zb.Expires != "0" {
		observe(t, target, "CP-RESEND", "copy_replace_metadata", `six headers kept; the store does not return Expires "0" as written`)
	}
}

// cpNewKey: a copy to a new key keeps the six headers and foreign metadata,
// and stamps a new object id.
func cpNewKey(t *testing.T, target string) {
	d, sdk, bucket := newDriver(t, target), sdkClient(t, target), env(t, target, "BUCKET")
	ctx := opCtx(t)
	base := testKey(t, "cp-newkey/"+newUUID(t)+"/")
	srcRaw, dstRaw := base+"src", base+"dst"
	sweep(t, target, srcRaw, dstRaw)
	if err := rawPut(ctx, sdk, bucket, srcRaw, fullHeaders, map[string]string{"compat-foreign": "kept-value"}, "newkey"); err != nil {
		t.Fatalf("put: %v", errKind(err))
	}
	src, dst := mustKey(t, srcRaw), mustKey(t, dstRaw)
	srcInfo, err := d.Head(ctx, src, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	res, err := newTransfer().Copy(ctx, d, access.DefaultPolicy(), src, dst)
	if err != nil {
		t.Fatalf("Copy: %v", errKind(err))
	}
	if res.Meta.ID == "" {
		t.Errorf("the copy has no object id")
	}
	dstInfo, err := d.Head(ctx, dst, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head of the copy: %v", err)
	}
	if srcInfo.Headers() != dstInfo.Headers() {
		t.Errorf("the six headers differ after the copy")
	}
	if got := backend.Foreign(dstInfo.Metadata)["compat-foreign"]; got != "kept-value" {
		t.Errorf("foreign metadata not kept")
	}
	if got := readAll(t, d, dst); got != "newkey" {
		t.Errorf("copy body differs")
	}
}

// mutatingBackend changes the source just before a Copy reaches the store,
// the way a concurrent writer would.
type mutatingBackend struct {
	backend.Backend
	src    key.Key
	always bool
	calls  int
	t      *testing.T
}

func (m *mutatingBackend) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	m.calls++
	if m.always || m.calls == 1 {
		body := "changed-" + newUUID(m.t)
		if _, err := m.Put(ctx, m.src, strings.NewReader(body), int64(len(body)), backend.PutOptions{}); err != nil {
			return backend.ObjectInfo{}, err
		}
	}
	return m.Backend.Copy(ctx, src, dst, o)
}

// cpStale: a source that changes between the HEAD and the copy is detected
// by the If-Match precondition; one retry follows the change and a second
// change is a conflict.
func cpStale(t *testing.T, target string) {
	d := newDriver(t, target)
	ctx := opCtx(t)
	base := testKey(t, "cp-stale/"+newUUID(t)+"/")
	sweep(t, target, base+"src", base+"dst1", base+"dst2")
	src := mustKey(t, base+"src")
	if _, err := d.Put(ctx, src, strings.NewReader("original"), 8, backend.PutOptions{}); err != nil {
		t.Fatalf("Put: %v", errKind(err))
	}

	once := &mutatingBackend{Backend: d, src: src, t: t}
	dst1 := mustKey(t, base+"dst1")
	if _, err := newTransfer().Copy(ctx, once, access.DefaultPolicy(), src, dst1); err != nil {
		t.Fatalf("Copy after one change: %v", errKind(err))
	}
	if got, want := readAll(t, d, dst1), readAll(t, d, src); got != want || got == "original" {
		t.Errorf("the retried copy did not carry the changed source")
	}

	always := &mutatingBackend{Backend: d, src: src, always: true, t: t}
	dst2 := mustKey(t, base+"dst2")
	_, err := newTransfer().Copy(ctx, always, access.DefaultPolicy(), src, dst2)
	if !errors.Is(err, transfer.ErrCopyConflict) {
		t.Errorf("Copy of a source that keeps changing: %v, want ErrCopyConflict", errKind(err))
	}
	if _, err := d.Head(ctx, dst2, backend.Conditions{}); !errors.Is(err, backend.ErrNotFound) {
		t.Errorf("a conflicting copy left a destination: %v", errKind(err))
	}
}

// cpAttrs (U6) records, per attribute, whether a header patch keeps what the
// store holds beyond the six headers. An attribute the driver passes through
// Preserve must be kept when the store reported it before.
func cpAttrs(t *testing.T, target string) {
	d, sdk, bucket := newDriver(t, target), sdkClient(t, target), env(t, target, "BUCKET")
	ctx := opCtx(t)
	svc := newTransfer()
	base := testKey(t, "cp-attrs/"+newUUID(t)+"/")

	type attr struct {
		name    string
		preKey  string // key of ObjectInfo.Preserve, when the driver keeps it
		put     func(in *s3.PutObjectInput)
		after   func(k string) (string, bool) // current value of the attribute, and whether the store reports it
		tagging bool
	}
	head := func(k string) *s3.HeadObjectOutput {
		out, err := sdk.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(k), ChecksumMode: types.ChecksumModeEnabled})
		if err != nil {
			return nil
		}
		return out
	}
	attrs := []attr{
		{name: "storage_class", preKey: "storage-class",
			put: func(in *s3.PutObjectInput) { in.StorageClass = types.StorageClassStandardIa },
			after: func(k string) (string, bool) {
				if h := head(k); h != nil && h.StorageClass == types.StorageClassStandardIa {
					return string(h.StorageClass), true
				}
				return "", false
			}},
		{name: "sse", preKey: "sse",
			put: func(in *s3.PutObjectInput) { in.ServerSideEncryption = types.ServerSideEncryptionAes256 },
			after: func(k string) (string, bool) {
				if h := head(k); h != nil && h.ServerSideEncryption == types.ServerSideEncryptionAes256 {
					return string(h.ServerSideEncryption), true
				}
				return "", false
			}},
		{name: "tags", tagging: true,
			after: func(k string) (string, bool) {
				out, err := sdk.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String(k)})
				if err != nil {
					return "", false
				}
				for _, tg := range out.TagSet {
					if aws.ToString(tg.Key) == "compat" && aws.ToString(tg.Value) == "yes" {
						return "compat=yes", true
					}
				}
				return "", false
			}},
		{name: "redirect", preKey: "website-redirect",
			put: func(in *s3.PutObjectInput) { in.WebsiteRedirectLocation = aws.String("/compat-redirect-target") },
			after: func(k string) (string, bool) {
				if h := head(k); h != nil && aws.ToString(h.WebsiteRedirectLocation) != "" {
					return aws.ToString(h.WebsiteRedirectLocation), true
				}
				return "", false
			}},
		{name: "checksum",
			put: func(in *s3.PutObjectInput) { in.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32 },
			after: func(k string) (string, bool) {
				if h := head(k); h != nil && aws.ToString(h.ChecksumCRC32) != "" {
					return aws.ToString(h.ChecksumCRC32), true
				}
				return "", false
			}},
	}

	var parts []string
	for _, a := range attrs {
		raw := base + a.name
		sweep(t, target, raw)
		in := &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(raw), Body: bytes.NewReader([]byte("attrs"))}
		if a.put != nil {
			a.put(in)
		}
		if _, err := sdk.PutObject(ctx, in); err != nil {
			parts = append(parts, a.name+"=unsupported")
			continue
		}
		if a.tagging {
			_, err := sdk.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket: aws.String(bucket), Key: aws.String(raw),
				Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("compat"), Value: aws.String("yes")}}},
			})
			if err != nil {
				parts = append(parts, a.name+"=unsupported")
				continue
			}
		}
		k := mustKey(t, raw)
		wasValue, was := a.after(raw)
		if !was {
			parts = append(parts, a.name+"=unsupported") // the store does not report it back
			continue
		}
		info, err := d.Head(ctx, k, backend.Conditions{})
		if err != nil {
			t.Errorf("%s: Head: %v", a.name, errKind(err))
			continue
		}
		preBefore := info.Preserve[a.preKey]
		if _, err := svc.PatchHeaders(ctx, d, access.DefaultPolicy(), k, transfer.HeaderPatch{CacheControl: ptr("max-age=60")}); err != nil {
			parts = append(parts, a.name+"=patch_failed:"+errKind(err))
			if a.preKey != "" {
				t.Errorf("%s: PatchHeaders failed on an object that reports the attribute", a.name)
			}
			continue
		}
		nowValue, now := a.after(raw)
		status := "kept"
		if !now || nowValue != wasValue {
			status = "dropped"
		}
		parts = append(parts, a.name+"="+status)
		if a.preKey == "" {
			continue
		}
		if status != "kept" {
			t.Errorf("%s: dropped by a header patch although the store reported it before", a.name)
		}
		if after, err := d.Head(ctx, k, backend.Conditions{}); err == nil && preBefore != "" && after.Preserve[a.preKey] != preBefore {
			t.Errorf("%s: Preserve changed by a header patch", a.name)
		}
	}
	observe(t, target, "CP-ATTRS", "copy_replace_metadata", strings.Join(parts, " "))
}
