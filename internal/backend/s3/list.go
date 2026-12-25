package s3

import (
	"context"
	"errors"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// List implements backend.Backend with ListObjectsV2. It never sends
// StartAfter or EncodingType, so keys come back as the store holds them.
func (d *Driver) List(ctx context.Context, o backend.ListOptions) (backend.ListPage, error) {
	in := &awss3.ListObjectsV2Input{
		Bucket:            d.bkt(),
		Prefix:            optStr(o.Prefix.Raw()),
		Delimiter:         optStr(o.Delimiter),
		ContinuationToken: optStr(o.Token),
	}
	if o.MaxKeys > 0 {
		in.MaxKeys = aws.Int32(o.MaxKeys)
	}
	out, err := d.client.ListObjectsV2(ctx, in)
	if err != nil {
		me := mapError("List", err)
		if o.Token != "" && errors.Is(me, backend.ErrBackend) {
			var re *smithyhttp.ResponseError
			if errors.As(err, &re) {
				status := re.HTTPStatusCode()
				switch {
				case status == http.StatusBadRequest && (me.Cause == "InvalidArgument" || me.Cause == "InvalidToken" || me.Cause == "InvalidRequest"):
					me.Kind = backend.ErrInvalidToken
				case status >= 400 && status < 500 && me.Cause == "InvalidContinuation": // R2; the status is unconfirmed, so any 4xx
					me.Kind = backend.ErrInvalidToken
				}
			}
		}
		return backend.ListPage{}, me
	}
	page := backend.ListPage{
		Truncated: aws.ToBool(out.IsTruncated),
		NextToken: aws.ToString(out.NextContinuationToken),
	}
	for _, c := range out.Contents {
		page.Objects = append(page.Objects, backend.ListObject{
			Key:          aws.ToString(c.Key),
			Size:         aws.ToInt64(c.Size),
			ETag:         aws.ToString(c.ETag),
			LastModified: aws.ToTime(c.LastModified),
		})
	}
	for _, p := range out.CommonPrefixes {
		page.Prefixes = append(page.Prefixes, aws.ToString(p.Prefix))
	}
	if !page.Truncated {
		page.NextToken = ""
	}
	return page, nil
}
