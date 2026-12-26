package s3

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

// names decodes the names in a listing that was asked for with
// EncodingType=url. Without that, one name with a character that XML cannot
// carry (a control character, U+FFFE or U+FFFF) makes the whole answer
// unreadable (ADR 0014 section 5).
type names struct {
	encoded bool // the store says so in its answer; one that cannot encode sends names as they are
	bad     bool
}

func namesOf(e types.EncodingType) names { return names{encoded: e == types.EncodingTypeUrl} }

// get returns one name as the store holds it. A space comes as "+" or as "%20",
// depending on the store, and a plus sign always as "%2B".
func (n *names) get(s *string) string {
	if !n.encoded {
		return aws.ToString(s)
	}
	raw, err := url.QueryUnescape(aws.ToString(s))
	n.bad = n.bad || err != nil
	return raw
}

// err fails the page when a name could not be decoded: a guess would name
// another object. It holds no part of the name.
func (n *names) err(op string) error {
	if !n.bad {
		return nil
	}
	return &backend.Error{Op: op, Kind: backend.ErrBackend, Cause: "undecodable name"}
}

// List implements backend.Backend with ListObjectsV2. It never sends
// StartAfter.
func (d *Driver) List(ctx context.Context, o backend.ListOptions) (backend.ListPage, error) {
	in := &awss3.ListObjectsV2Input{
		Bucket:            d.bkt(),
		Prefix:            optStr(o.Prefix.Raw()),
		Delimiter:         optStr(o.Delimiter),
		ContinuationToken: optStr(o.Token),
		EncodingType:      types.EncodingTypeUrl,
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
	if out.IsTruncated == nil {
		// Every listing says whether there is more. The SDK reads a 200 that is
		// something else (an empty body, another service's page) as an empty
		// listing, and nobody may take that for an empty store.
		return backend.ListPage{}, &backend.Error{Op: "List", Kind: backend.ErrUnavailable, Cause: "malformed listing"}
	}
	page := backend.ListPage{
		Truncated: aws.ToBool(out.IsTruncated),
		NextToken: aws.ToString(out.NextContinuationToken),
	}
	n := namesOf(out.EncodingType)
	for _, c := range out.Contents {
		page.Objects = append(page.Objects, backend.ListObject{
			Key:          n.get(c.Key),
			Size:         aws.ToInt64(c.Size),
			ETag:         aws.ToString(c.ETag),
			LastModified: aws.ToTime(c.LastModified),
		})
	}
	for _, p := range out.CommonPrefixes {
		page.Prefixes = append(page.Prefixes, n.get(p.Prefix))
	}
	if err := n.err("List"); err != nil {
		return backend.ListPage{}, err
	}
	if !page.Truncated {
		page.NextToken = ""
	}
	return page, nil
}
