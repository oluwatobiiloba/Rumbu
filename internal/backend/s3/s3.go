// Package s3 is the backend.Backend driver for S3-compatible stores. It uses
// static credentials only and never reads the AWS environment.
package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/netx"
)

// Config describes one store.
type Config struct {
	Endpoint, Region, Bucket string
	PathStyle                bool
	AccessKeyID              string
	SecretAccessKey          string
	// Caps says which optional operations the store supports.
	Caps backend.Capabilities
}

// String omits the credentials so a Config never prints them.
func (c Config) String() string {
	return fmt.Sprintf("s3.Config{Endpoint:%q Region:%q Bucket:%q PathStyle:%t AccessKeyID:[redacted] SecretAccessKey:[redacted]}",
		c.Endpoint, c.Region, c.Bucket, c.PathStyle)
}

// GoString is the %#v form; it redacts like String.
func (c Config) GoString() string { return c.String() }

// Format makes every verb, %v %+v %#v %s, print the redacted form.
func (c Config) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue redacts the credentials for slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Driver is a backend.Backend over one bucket. It is safe for concurrent use.
type Driver struct {
	client *awss3.Client
	bucket string
	caps   backend.Capabilities
}

var _ backend.Backend = (*Driver)(nil)

// New builds a driver with its own transport.
func New(c Config) (*Driver, error) { return newDriver(c) }

// newDriver applies optFns last; tests use it to limit retries.
func newDriver(c Config, optFns ...func(*awss3.Options)) (*Driver, error) {
	if c.Region == "" || c.Bucket == "" || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("s3: region, bucket and credentials are required")
	}
	var baseEndpoint *string
	if c.Endpoint != "" { // empty means AWS: the SDK resolves the regional endpoint
		u, err := url.Parse(c.Endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("s3: endpoint must be an http or https URL")
		}
		baseEndpoint = aws.String(c.Endpoint)
	}
	tr := &http.Transport{
		DialContext:           netx.DialContext(&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}),
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   64,
		ForceAttemptHTTP2:     true,
	}
	client := awss3.New(awss3.Options{
		BaseEndpoint:               baseEndpoint,
		Region:                     c.Region,
		Credentials:                credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, ""),
		UsePathStyle:               c.PathStyle,
		HTTPClient:                 &http.Client{Transport: tr},
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}, optFns...)
	return &Driver{client: client, bucket: c.Bucket, caps: c.Caps}, nil
}

func (d *Driver) bkt() *string { return aws.String(d.bucket) }

func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return aws.String(s)
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return aws.Time(t)
}

func lowerKeys(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[strings.ToLower(k)] = v
	}
	return out
}

// Head implements backend.Backend.
func (d *Driver) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	out, err := d.client.HeadObject(ctx, &awss3.HeadObjectInput{
		Bucket:            d.bkt(),
		Key:               aws.String(k.Raw()),
		IfMatch:           optStr(c.IfMatch),
		IfNoneMatch:       optStr(c.IfNoneMatch),
		IfModifiedSince:   optTime(c.IfModifiedSince),
		IfUnmodifiedSince: optTime(c.IfUnmodifiedSince),
	})
	if err != nil {
		return backend.ObjectInfo{}, mapError("Head", err)
	}
	return backend.ObjectInfo{
		Size:         aws.ToInt64(out.ContentLength),
		ETag:         aws.ToString(out.ETag),
		LastModified: aws.ToTime(out.LastModified),
		ContentType:  aws.ToString(out.ContentType),
		Metadata:     lowerKeys(out.Metadata),
	}, nil
}

// Get implements backend.Backend. For a ranged answer Info.Size is the whole
// object size from Content-Range, never the body length.
func (d *Driver) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	out, err := d.client.GetObject(ctx, &awss3.GetObjectInput{
		Bucket:            d.bkt(),
		Key:               aws.String(k.Raw()),
		Range:             optStr(o.Range),
		IfMatch:           optStr(o.IfMatch),
		IfNoneMatch:       optStr(o.IfNoneMatch),
		IfModifiedSince:   optTime(o.IfModifiedSince),
		IfUnmodifiedSince: optTime(o.IfUnmodifiedSince),
	})
	if err != nil {
		return nil, mapError("Get", err)
	}
	obj := &backend.Object{
		Body: out.Body,
		Info: backend.ObjectInfo{
			Size:         aws.ToInt64(out.ContentLength),
			ETag:         aws.ToString(out.ETag),
			LastModified: aws.ToTime(out.LastModified),
			ContentType:  aws.ToString(out.ContentType),
			Metadata:     lowerKeys(out.Metadata),
		},
	}
	if cr := aws.ToString(out.ContentRange); cr != "" {
		r, ok := parseContentRange(cr)
		if !ok {
			_ = out.Body.Close()
			return nil, &backend.Error{Op: "Get", Kind: backend.ErrBackend, Cause: "malformed Content-Range"}
		}
		obj.Range = &r
		obj.Info.Size = r.Total
	}
	return obj, nil
}

// parseContentRange parses "bytes <start>-<end>/<total>".
func parseContentRange(s string) (backend.ContentRange, bool) {
	rest, ok := strings.CutPrefix(s, "bytes ")
	if !ok {
		return backend.ContentRange{}, false
	}
	span, total, ok := strings.Cut(rest, "/")
	if !ok {
		return backend.ContentRange{}, false
	}
	first, last, ok := strings.Cut(span, "-")
	if !ok {
		return backend.ContentRange{}, false
	}
	var r backend.ContentRange
	var e1, e2, e3 error
	r.Start, e1 = strconv.ParseInt(first, 10, 64)
	r.End, e2 = strconv.ParseInt(last, 10, 64)
	r.Total, e3 = strconv.ParseInt(total, 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || r.Start < 0 || r.End < r.Start || r.Total <= r.End {
		return backend.ContentRange{}, false
	}
	return r, true
}

// Put implements backend.Backend and HEADs the key afterwards for the full info.
func (d *Driver) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o backend.PutOptions) (backend.ObjectInfo, error) {
	_, err := d.client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:        d.bkt(),
		Key:           aws.String(k.Raw()),
		Body:          body,
		ContentLength: aws.Int64(size),
		ContentType:   optStr(o.ContentType),
		Metadata:      o.Metadata,
	})
	if err != nil {
		return backend.ObjectInfo{}, mapError("Put", err)
	}
	return d.headAfter(ctx, "Put", k)
}

func (d *Driver) headAfter(ctx context.Context, op string, k key.Key) (backend.ObjectInfo, error) {
	info, err := d.Head(ctx, k, backend.Conditions{})
	if err != nil {
		var be *backend.Error
		if errors.As(err, &be) {
			be.Op = op
		}
		return backend.ObjectInfo{}, err
	}
	return info, nil
}

// Delete implements backend.Backend; a missing key is not an error.
func (d *Driver) Delete(ctx context.Context, k key.Key) error {
	_, err := d.client.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: d.bkt(), Key: aws.String(k.Raw())})
	if err != nil {
		if me := mapError("Delete", err); !errors.Is(me, backend.ErrNotFound) {
			return me
		}
	}
	return nil
}

// CreateMultipart implements backend.Backend.
func (d *Driver) CreateMultipart(ctx context.Context, k key.Key, o backend.PutOptions) (string, error) {
	out, err := d.client.CreateMultipartUpload(ctx, &awss3.CreateMultipartUploadInput{
		Bucket:      d.bkt(),
		Key:         aws.String(k.Raw()),
		ContentType: optStr(o.ContentType),
		Metadata:    o.Metadata,
	})
	if err != nil {
		return "", mapError("CreateMultipart", err)
	}
	id := aws.ToString(out.UploadId)
	if id == "" {
		return "", &backend.Error{Op: "CreateMultipart", Kind: backend.ErrBackend, Cause: "empty upload id"}
	}
	return id, nil
}

// UploadPart implements backend.Backend.
func (d *Driver) UploadPart(ctx context.Context, k key.Key, uploadID string, n int32, body io.ReadSeeker, size int64) (string, error) {
	out, err := d.client.UploadPart(ctx, &awss3.UploadPartInput{
		Bucket:        d.bkt(),
		Key:           aws.String(k.Raw()),
		UploadId:      aws.String(uploadID),
		PartNumber:    aws.Int32(n),
		Body:          body,
		ContentLength: aws.Int64(size),
	})
	if err != nil {
		return "", mapError("UploadPart", err)
	}
	return aws.ToString(out.ETag), nil
}

// CompleteMultipart implements backend.Backend and HEADs the key afterwards.
func (d *Driver) CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []backend.CompletedPart) (backend.ObjectInfo, error) {
	cp := make([]types.CompletedPart, len(parts))
	for i, p := range parts {
		cp[i] = types.CompletedPart{PartNumber: aws.Int32(p.Number), ETag: aws.String(p.ETag)}
	}
	if _, err := d.client.CompleteMultipartUpload(ctx, &awss3.CompleteMultipartUploadInput{
		Bucket:          d.bkt(),
		Key:             aws.String(k.Raw()),
		UploadId:        aws.String(uploadID),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: cp},
	}); err != nil {
		return backend.ObjectInfo{}, mapError("CompleteMultipart", err)
	}
	return d.headAfter(ctx, "CompleteMultipart", k)
}

// AbortMultipart implements backend.Backend.
func (d *Driver) AbortMultipart(ctx context.Context, k key.Key, uploadID string) error {
	_, err := d.client.AbortMultipartUpload(ctx, &awss3.AbortMultipartUploadInput{
		Bucket:   d.bkt(),
		Key:      aws.String(k.Raw()),
		UploadId: aws.String(uploadID),
	})
	if err != nil {
		return mapError("AbortMultipart", err)
	}
	return nil
}

// CheckBucket implements backend.Backend with HeadBucket.
func (d *Driver) CheckBucket(ctx context.Context) error {
	if _, err := d.client.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: d.bkt()}); err != nil {
		me := mapError("CheckBucket", err)
		if errors.Is(me, backend.ErrNotFound) {
			// A missing bucket is a misconfiguration, not a missing object.
			me.Kind, me.Cause = backend.ErrBackend, "bucket not found"
		}
		return me
	}
	return nil
}

// Capabilities returns the flags the driver was configured with.
func (d *Driver) Capabilities() backend.Capabilities { return d.caps }

// List implements backend.Backend. Not implemented yet.
func (d *Driver) List(context.Context, backend.ListOptions) (backend.ListPage, error) {
	return backend.ListPage{}, &backend.Error{Op: "List", Kind: backend.ErrBackend, Cause: "not implemented"}
}

// Copy implements backend.Backend. Not implemented yet.
func (d *Driver) Copy(context.Context, key.Key, key.Key, backend.CopyOptions) (backend.ObjectInfo, error) {
	return backend.ObjectInfo{}, &backend.Error{Op: "Copy", Kind: backend.ErrBackend, Cause: "not implemented"}
}
