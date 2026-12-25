package s3

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// PresignGet implements backend.Backend.
func (d *Driver) PresignGet(ctx context.Context, k key.Key, o backend.PresignGetOptions, ttl time.Duration) (backend.PresignedRequest, error) {
	const op = "PresignGet"
	if err := backend.CheckPresignTTL(op, ttl); err != nil {
		return backend.PresignedRequest{}, err
	}
	req, err := d.signer.PresignGetObject(ctx, &awss3.GetObjectInput{
		Bucket:                     d.bkt(),
		Key:                        aws.String(k.Raw()),
		ResponseContentType:        optStr(o.ContentType),
		ResponseContentDisposition: optStr(o.ContentDisposition),
		ResponseCacheControl:       optStr(o.CacheControl),
	}, awss3.WithPresignExpires(ttl))
	return presigned(op, req, err)
}

// PresignPut implements backend.Backend.
func (d *Driver) PresignPut(ctx context.Context, k key.Key, o backend.PutOptions, ttl time.Duration) (backend.PresignedRequest, error) {
	const op = "PresignPut"
	if err := backend.CheckPresignTTL(op, ttl); err != nil {
		return backend.PresignedRequest{}, err
	}
	ct := o.ContentType
	if ct == "" {
		ct = backend.DefaultContentType
	}
	req, err := d.signer.PresignPutObject(ctx, &awss3.PutObjectInput{
		Bucket:      d.bkt(),
		Key:         aws.String(k.Raw()),
		ContentType: aws.String(ct),
		Metadata:    o.Metadata,
		IfMatch:     optStr(o.Cond.IfMatch),
		IfNoneMatch: noneMatch(o.Cond),
	}, awss3.WithPresignExpires(ttl))
	return presigned(op, req, err)
}

// PresignPart implements backend.Backend.
func (d *Driver) PresignPart(ctx context.Context, k key.Key, uploadID string, n int32, ttl time.Duration) (backend.PresignedRequest, error) {
	const op = "PresignPart"
	if err := backend.CheckPresignTTL(op, ttl); err != nil {
		return backend.PresignedRequest{}, err
	}
	if uploadID == "" || n < 1 || n > backend.MaxParts {
		return backend.PresignedRequest{}, &backend.Error{Op: op, Kind: backend.ErrBackend, Cause: "part number or upload id out of range"}
	}
	req, err := d.signer.PresignUploadPart(ctx, &awss3.UploadPartInput{
		Bucket:     d.bkt(),
		Key:        aws.String(k.Raw()),
		UploadId:   aws.String(uploadID),
		PartNumber: aws.Int32(n),
	}, awss3.WithPresignExpires(ttl))
	return presigned(op, req, err)
}

// presigned converts the SDK's result. SignedHeader holds every header the
// signature covers; the client sets Host itself.
func presigned(op string, req *v4.PresignedHTTPRequest, err error) (backend.PresignedRequest, error) {
	if err != nil {
		return backend.PresignedRequest{}, mapError(op, err)
	}
	out := backend.PresignedRequest{URL: req.URL, Method: req.Method, Headers: map[string]string{}}
	for name, vs := range req.SignedHeader {
		if http.CanonicalHeaderKey(name) != "Host" {
			out.Headers[strings.ToLower(name)] = strings.Join(vs, ",")
		}
	}
	return out, nil
}
