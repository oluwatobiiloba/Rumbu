package s3

import (
	"context"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// copySource builds the x-amz-copy-source value: the bucket and each
// "/"-separated key segment path-escaped, with "+" written as %2B.
func copySource(bucket, raw string) string {
	segs := strings.Split(raw, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(s), "+", "%2B")
	}
	return url.PathEscape(bucket) + "/" + strings.Join(segs, "/")
}

// Copy implements backend.Backend with CopyObject and the REPLACE directive,
// then HEADs the destination for the full info.
func (d *Driver) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	h := o.Headers
	in := &awss3.CopyObjectInput{
		Bucket:             d.bkt(),
		Key:                aws.String(dst.Raw()),
		CopySource:         aws.String(copySource(d.bucket, src.Raw())),
		MetadataDirective:  types.MetadataDirectiveReplace,
		CopySourceIfMatch:  optStr(o.IfMatch),
		ContentType:        optStr(h.ContentType),
		CacheControl:       optStr(h.CacheControl),
		ContentDisposition: optStr(h.ContentDisposition),
		ContentEncoding:    optStr(h.ContentEncoding),
		ContentLanguage:    optStr(h.ContentLanguage),
		Metadata:           o.Metadata,
	}
	if v := o.Preserve[preserveStorageClass]; v != "" {
		in.StorageClass = types.StorageClass(v)
	}
	if v := o.Preserve[preserveSSE]; v != "" {
		in.ServerSideEncryption = types.ServerSideEncryption(v)
		if v == string(types.ServerSideEncryptionAwsKms) {
			in.SSEKMSKeyId = optStr(o.Preserve[preserveSSEKMSKeyID])
		}
	}
	in.WebsiteRedirectLocation = optStr(o.Preserve[preserveRedirect])

	var optFns []func(*awss3.Options)
	if h.Expires != "" {
		// Expires is sent verbatim: the SDK's own field only takes a time.
		optFns = append(optFns, func(opt *awss3.Options) {
			opt.APIOptions = append(opt.APIOptions, func(s *middleware.Stack) error {
				return smithyhttp.SetHeaderValue("Expires", h.Expires)(s)
			})
		})
	}
	out, err := d.client.CopyObject(ctx, in, optFns...)
	if err != nil {
		return backend.ObjectInfo{}, mapError("Copy", err)
	}
	var etag string
	if out.CopyObjectResult != nil {
		etag = aws.ToString(out.CopyObjectResult.ETag)
	}
	return d.headAfter(ctx, "Copy", dst, etag, out.ResultMetadata)
}
