package transfer

import (
	"bytes"
	"context"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// terseCopy reports only what an S3 CopyObject answer holds.
type terseCopy struct{ backend.Backend }

func (c terseCopy) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	info, err := c.Backend.Copy(ctx, src, dst, o)
	return backend.ObjectInfo{ETag: info.ETag, LastModified: info.LastModified}, err
}

// TestCompleteDescribesPublishedObject: the result names the size and type also
// when the copy that published the object did not.
func TestCompleteDescribesPublishedObject(t *testing.T) {
	f := memfake.New()
	k, id := mustKey(t, "a"), newID()
	if _, err := f.Put(context.Background(), k, bytes.NewReader([]byte("hello")), 5, backend.PutOptions{
		ContentType: "text/plain", Metadata: (backend.Meta{ID: id}).Encode(),
	}); err != nil {
		t.Fatal(err)
	}
	svc, _ := newSvc(testLimits(), Hooks{})
	res, err := svc.Complete(context.Background(), terseCopy{f}, access.DefaultPolicy(), k, Direct{
		ObjectID: id, Visibility: backend.Public, ClassOK: func(backend.Class) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	stored := headInfo(t, f, k)
	if res.Info.Size != 5 || res.Info.ContentType != "text/plain" || res.Info.ETag != stored.ETag || res.Info.LastModified.IsZero() ||
		res.Meta.ID != id || res.Visibility != backend.Public || res.Class != backend.ClassNone {
		t.Errorf("result = %+v", res)
	}
}
