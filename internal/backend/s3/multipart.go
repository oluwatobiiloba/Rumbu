package s3

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// ListParts implements backend.Backend.
func (d *Driver) ListParts(ctx context.Context, k key.Key, uploadID string, o backend.ListPartsOptions) (backend.PartPage, error) {
	in := &awss3.ListPartsInput{
		Bucket:   d.bkt(),
		Key:      aws.String(k.Raw()),
		UploadId: aws.String(uploadID),
	}
	if o.After > 0 {
		in.PartNumberMarker = aws.String(strconv.Itoa(int(o.After)))
	}
	if o.Max > 0 {
		in.MaxParts = aws.Int32(o.Max)
	}
	out, err := d.client.ListParts(ctx, in)
	if err != nil {
		return backend.PartPage{}, mapError("ListParts", err)
	}
	page := backend.PartPage{Truncated: aws.ToBool(out.IsTruncated)}
	for _, p := range out.Parts {
		page.Parts = append(page.Parts, backend.Part{
			Number: aws.ToInt32(p.PartNumber),
			ETag:   aws.ToString(p.ETag),
			Size:   aws.ToInt64(p.Size),
		})
	}
	return page, nil
}

// uploadCursor is the content of a ListMultipartUploads token: S3 pages by a
// key and an upload ID together. Key is bytes because another program's key
// need not be UTF-8, and a JSON string would change it.
type uploadCursor struct {
	Key []byte `json:"k"`
	ID  string `json:"u"`
}

func (c uploadCursor) encode() (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decodeUploadCursor(token string) (uploadCursor, bool) {
	var c uploadCursor
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || json.Unmarshal(b, &c) != nil || len(c.Key) == 0 {
		return uploadCursor{}, false
	}
	return c, true
}

// ListMultipartUploads implements backend.Backend. A truncated page that
// hands back the marker it was asked with is an error. Markers that go round in
// a circle are not noticed here, so a caller limits its pages.
func (d *Driver) ListMultipartUploads(ctx context.Context, o backend.ListUploadsOptions) (backend.UploadPage, error) {
	const op = "ListMultipartUploads"
	in := &awss3.ListMultipartUploadsInput{Bucket: d.bkt(), EncodingType: types.EncodingTypeUrl}
	var from uploadCursor
	if o.Token != "" {
		var ok bool
		if from, ok = decodeUploadCursor(o.Token); !ok {
			return backend.UploadPage{}, &backend.Error{Op: op, Kind: backend.ErrInvalidToken}
		}
		in.KeyMarker, in.UploadIdMarker = aws.String(string(from.Key)), optStr(from.ID)
	}
	if o.Max > 0 {
		in.MaxUploads = aws.Int32(o.Max)
	}
	out, err := d.client.ListMultipartUploads(ctx, in)
	if err != nil {
		return backend.UploadPage{}, mapError(op, err)
	}
	page := backend.UploadPage{Truncated: aws.ToBool(out.IsTruncated)}
	n := namesOf(out.EncodingType)
	for _, u := range out.Uploads {
		page.Uploads = append(page.Uploads, backend.Upload{
			Key:       n.get(u.Key),
			ID:        aws.ToString(u.UploadId),
			Initiated: aws.ToTime(u.Initiated),
		})
	}
	next := uploadCursor{Key: []byte(n.get(out.NextKeyMarker)), ID: aws.ToString(out.NextUploadIdMarker)}
	if err := n.err(op); err != nil {
		return backend.UploadPage{}, err
	}
	if !page.Truncated {
		return page, nil
	}
	if last := len(page.Uploads) - 1; len(next.Key) == 0 && last >= 0 { // the store left the marker out
		next = uploadCursor{Key: []byte(page.Uploads[last].Key), ID: page.Uploads[last].ID}
	}
	if len(next.Key) == 0 || bytes.Equal(next.Key, from.Key) && next.ID == from.ID {
		return backend.UploadPage{}, &backend.Error{Op: op, Kind: backend.ErrBackend, Cause: "listing does not advance"}
	}
	if page.NextToken, err = next.encode(); err != nil {
		return backend.UploadPage{}, &backend.Error{Op: op, Kind: backend.ErrBackend, Cause: "cursor"}
	}
	return page, nil
}
