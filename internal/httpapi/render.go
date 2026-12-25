package httpapi

import (
	"encoding/json"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// objectInfo is the 201 body of putObject (spec schema ObjectInfo).
type objectInfo struct {
	Key          string `json:"key"`
	Size         int64  `json:"size"`
	ETag         string `json:"etag"`
	LastModified string `json:"last_modified"`
	ContentType  string `json:"content_type"`
	ObjectID     string `json:"object_id,omitempty"`
}

// objectInfoJSON renders the 201 body. It is the one place, besides the key
// package and the backend drivers, that reads the raw key: the caller chose
// the key and is entitled to see it echoed in the response.
func objectInfoJSON(k key.Key, info backend.ObjectInfo, id string) ([]byte, error) {
	return json.Marshal(objectInfo{
		Key:          k.Raw(),
		Size:         info.Size,
		ETag:         info.ETag,
		LastModified: info.LastModified.UTC().Format(time.RFC3339Nano),
		ContentType:  info.ContentType,
		ObjectID:     id,
	})
}

// listFolder and listFile are the two ListEntry shapes (spec schema
// ListEntry): a folder carries only kind and key, a file always carries size.
type listFolder struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

type listFile struct {
	Kind         string      `json:"kind"`
	Key          string      `json:"key"`
	Size         int64       `json:"size"`
	LastModified string      `json:"last_modified"`
	ETag         string      `json:"etag"`
	Access       *accessInfo `json:"access,omitempty"`
}

// listPageJSON renders one page (spec schema ListPage). Entries is never null,
// and next_cursor is left out on the last page. Like objectInfoJSON it reads
// raw keys and prefixes: the caller listed them and may see them.
func listPageJSON(page []listEntry, nextCursor string) ([]byte, error) {
	entries := make([]any, 0, len(page))
	for _, e := range page {
		if e.Folder {
			entries = append(entries, listFolder{Kind: "folder", Key: e.Prefix.Raw()})
			continue
		}
		entries = append(entries, listFile{
			Kind: "file", Key: e.Key.Raw(), Size: e.Size, ETag: e.ETag,
			LastModified: e.LastModified.UTC().Format(time.RFC3339Nano),
			Access:       newAccessInfo(e.Access),
		})
	}
	return json.Marshal(struct {
		Entries    []any  `json:"entries"`
		NextCursor string `json:"next_cursor,omitempty"`
	}{entries, nextCursor})
}

// batchResultJSON renders a BatchDeleteResult. Items keep the order of the
// request; those without a code are deleted. A key that did not parse is
// echoed as the caller wrote it. Both lists are never null.
func batchResultJSON(items []batchItem) ([]byte, error) {
	type failure struct {
		Key  string `json:"key"`
		Code Code   `json:"code"`
	}
	deleted, failed := []string{}, []failure{}
	for _, it := range items {
		name := it.orig
		if it.code != CodeInvalidKey {
			name = it.k.Raw()
		}
		if it.code == "" {
			deleted = append(deleted, name)
		} else {
			failed = append(failed, failure{name, it.code})
		}
	}
	return json.Marshal(struct {
		Deleted []string  `json:"deleted"`
		Errors  []failure `json:"errors"`
	}{deleted, failed})
}
