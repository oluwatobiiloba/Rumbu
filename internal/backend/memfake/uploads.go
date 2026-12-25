package memfake

import (
	"cmp"
	"context"
	"encoding/base64"
	"maps"
	"slices"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const maxPage = 1000 // S3's page size for parts and uploads

func pageSize(n int32) int {
	if n <= 0 || n > maxPage {
		return maxPage
	}
	return int(n)
}

// ListParts returns one page of an upload's parts.
func (f *Fake) ListParts(ctx context.Context, k key.Key, uploadID string, o backend.ListPartsOptions) (backend.PartPage, error) {
	leave, err := f.enter(ctx, "ListParts")
	defer leave()
	if err != nil {
		return backend.PartPage{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	u, err := f.openUpload("ListParts", uploadID, k.Raw())
	if err != nil {
		return backend.PartPage{}, err
	}
	var page backend.PartPage
	for _, n := range slices.Sorted(maps.Keys(u.parts)) {
		if n <= o.After {
			continue
		}
		if len(page.Parts) == pageSize(o.Max) {
			page.Truncated = true
			break
		}
		p := u.parts[n]
		page.Parts = append(page.Parts, backend.Part{Number: n, ETag: p.etag, Size: int64(len(p.data))})
	}
	return page, nil
}

// ListMultipartUploads returns one page of the open uploads, by key and then
// by upload ID. The token names the last upload returned.
func (f *Fake) ListMultipartUploads(ctx context.Context, o backend.ListUploadsOptions) (backend.UploadPage, error) {
	leave, err := f.enter(ctx, "ListMultipartUploads")
	defer leave()
	if err != nil {
		return backend.UploadPage{}, err
	}
	name := func(u backend.Upload) string { return u.Key + "\x00" + u.ID }
	var after string
	if o.Token != "" {
		b, derr := base64.RawURLEncoding.DecodeString(o.Token)
		if derr != nil {
			return backend.UploadPage{}, fail("ListMultipartUploads", backend.ErrInvalidToken, "")
		}
		after = string(b)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	all := make([]backend.Upload, 0, len(f.uploads))
	for id, u := range f.uploads {
		all = append(all, backend.Upload{Key: u.key, ID: id, Initiated: u.initiated})
	}
	slices.SortFunc(all, func(a, b backend.Upload) int { return cmp.Compare(name(a), name(b)) })
	var page backend.UploadPage
	for _, u := range all {
		if after != "" && name(u) <= after {
			continue
		}
		if len(page.Uploads) == pageSize(o.Max) {
			page.Truncated = true
			page.NextToken = base64.RawURLEncoding.EncodeToString([]byte(name(page.Uploads[len(page.Uploads)-1])))
			break
		}
		page.Uploads = append(page.Uploads, u)
	}
	return page, nil
}
