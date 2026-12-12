package httpapi

import (
	"encoding/json"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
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
