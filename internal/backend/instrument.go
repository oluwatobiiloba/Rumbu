package backend

import (
	"context"
	"io"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// Observer receives one call per backend method call.
type Observer func(op string, err error, d time.Duration)

type instrumented struct {
	b   Backend
	obs Observer
}

// Instrument wraps b so that obs sees every call with its method name,
// error and duration.
func Instrument(b Backend, obs Observer) Backend { return &instrumented{b: b, obs: obs} }

func (i *instrumented) observe(op string, start time.Time, err error) {
	i.obs(op, err, time.Since(start))
}

func (i *instrumented) Head(ctx context.Context, k key.Key, c Conditions) (ObjectInfo, error) {
	start := time.Now()
	v, err := i.b.Head(ctx, k, c)
	i.observe("Head", start, err)
	return v, err
}

func (i *instrumented) Get(ctx context.Context, k key.Key, o GetOptions) (*Object, error) {
	start := time.Now()
	v, err := i.b.Get(ctx, k, o)
	i.observe("Get", start, err)
	return v, err
}

func (i *instrumented) Put(ctx context.Context, k key.Key, body io.ReadSeeker, size int64, o PutOptions) (ObjectInfo, error) {
	start := time.Now()
	v, err := i.b.Put(ctx, k, body, size, o)
	i.observe("Put", start, err)
	return v, err
}

func (i *instrumented) Delete(ctx context.Context, k key.Key) error {
	start := time.Now()
	err := i.b.Delete(ctx, k)
	i.observe("Delete", start, err)
	return err
}

func (i *instrumented) CreateMultipart(ctx context.Context, k key.Key, o PutOptions) (string, error) {
	start := time.Now()
	v, err := i.b.CreateMultipart(ctx, k, o)
	i.observe("CreateMultipart", start, err)
	return v, err
}

func (i *instrumented) UploadPart(ctx context.Context, k key.Key, uploadID string, n int32, body io.ReadSeeker, size int64) (string, error) {
	start := time.Now()
	v, err := i.b.UploadPart(ctx, k, uploadID, n, body, size)
	i.observe("UploadPart", start, err)
	return v, err
}

func (i *instrumented) CompleteMultipart(ctx context.Context, k key.Key, uploadID string, parts []CompletedPart, cond WriteCondition) (ObjectInfo, error) {
	start := time.Now()
	v, err := i.b.CompleteMultipart(ctx, k, uploadID, parts, cond)
	i.observe("CompleteMultipart", start, err)
	return v, err
}

func (i *instrumented) AbortMultipart(ctx context.Context, k key.Key, uploadID string) error {
	start := time.Now()
	err := i.b.AbortMultipart(ctx, k, uploadID)
	i.observe("AbortMultipart", start, err)
	return err
}

func (i *instrumented) CheckBucket(ctx context.Context) error {
	start := time.Now()
	err := i.b.CheckBucket(ctx)
	i.observe("CheckBucket", start, err)
	return err
}

func (i *instrumented) List(ctx context.Context, o ListOptions) (ListPage, error) {
	start := time.Now()
	v, err := i.b.List(ctx, o)
	i.observe("List", start, err)
	return v, err
}

func (i *instrumented) Copy(ctx context.Context, src, dst key.Key, o CopyOptions) (ObjectInfo, error) {
	start := time.Now()
	v, err := i.b.Copy(ctx, src, dst, o)
	i.observe("Copy", start, err)
	return v, err
}

// Capabilities passes through unobserved: it makes no backend call.
func (i *instrumented) Capabilities() Capabilities { return i.b.Capabilities() }
