// Package publicaudit finds the objects of a store that are stamped public and
// says whether the public route serves them (ADR 0018 section 1). It only reads.
package publicaudit

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const (
	pageSize = 1000
	// headWorkers is how many objects are read at once.
	headWorkers = 16
)

var (
	// ErrListing means the store's listing did not lead to an end: a page
	// said there is more without saying where, or named a place seen before.
	ErrListing = errors.New("the store's listing has no end")
	errPanic   = errors.New("a worker panicked")
)

// KeyType says how a key came to be.
type KeyType string

// KeyType values. A forged key is marked as generated, but no key that RumbuFS
// generates looks like it.
const (
	Generated KeyType = "generated"
	Chosen    KeyType = "chosen"
	Forged    KeyType = "forged"
)

// Object is one object that is stamped public.
type Object struct {
	Key key.Key
	// Block is nil when the public route serves the object now, else the rule
	// of package access that forbids it.
	Block error
	// Class and Source are what the object has when public.
	Class        backend.Class
	Source       access.Source
	KeyType      KeyType
	Size         int64
	LastModified time.Time
}

// NeedsReview reports a state that normal use of RumbuFS does not lead to.
func (o Object) NeedsReview() bool { return o.Block != nil || o.KeyType == Forged }

// Counts sum up a run.
type Counts struct {
	// Checked is the number of objects whose metadata was read.
	Checked int
	// Public are served now; PublicPII are those of class pii.
	Public, PublicPII int
	// Blocked are stamped public but not served.
	Blocked, Forged, NeedsReview int
	// Skipped are names that the public route never serves.
	Skipped int
	// Gone are objects that were listed, but no longer there when read.
	Gone int
}

func (c *Counts) add(o Object) {
	if o.Block != nil {
		c.Blocked++
	} else {
		c.Public++
		if o.Class == backend.ClassPII {
			c.PublicPII++
		}
	}
	if o.KeyType == Forged {
		c.Forged++
	}
	if o.NeedsReview() {
		c.NeedsReview++
	}
}

// Scan reads every object of be under prefix and calls emit for each one that
// is stamped public, in the order of the listing. It holds one page at a time.
// Any error ends the run. What was read before it is still reported, and the
// counts cover that part. An object that is gone since the listing is counted,
// but not reported.
func Scan(ctx context.Context, be backend.Backend, pol *access.Policy, prefix key.Prefix, emit func(Object) error) (Counts, error) {
	var c Counts
	seen := map[string]bool{}
	for token := ""; ; {
		page, err := be.List(ctx, backend.ListOptions{Prefix: prefix, Token: token, MaxKeys: pageSize})
		if err != nil {
			return c, err
		}
		var keys []key.Key
		for _, o := range page.Objects {
			k, err := key.Parse(o.Key)
			if err != nil || k.IsReserved() || k.IsFolderMarker() {
				c.Skipped++
				continue
			}
			keys = append(keys, k)
		}
		results, readErr := readAll(ctx, be, pol, keys)
		for _, r := range results {
			if r.gone {
				c.Gone++
			}
			if !r.read {
				continue
			}
			c.Checked++
			if !r.stamped {
				continue
			}
			if err := emit(r.o); err != nil {
				return c, err
			}
			c.add(r.o)
		}
		if readErr != nil {
			return c, readErr
		}
		if !page.Truncated {
			return c, nil
		}
		if page.NextToken == "" || seen[page.NextToken] {
			return c, ErrListing
		}
		seen[page.NextToken] = true
		token = page.NextToken
	}
}

// result is one object: read, gone, or neither when the run ended before it.
type result struct {
	o                   Object
	read, gone, stamped bool
}

// readAll judges keys, a few at a time, and keeps their order. With an error it
// returns what it has.
func readAll(ctx context.Context, be backend.Backend, pol *access.Policy, keys []key.Key) ([]result, error) {
	out := make([]result, len(keys))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(headWorkers)
	for i, k := range keys {
		g.Go(func() (err error) {
			defer func() {
				if recover() != nil { // nothing above a goroutine recovers.
					err = errPanic
				}
			}()
			if ctx.Err() != nil {
				return ctx.Err() // an earlier read failed: start no new one.
			}
			info, err := be.Head(ctx, k, backend.Conditions{})
			if errors.Is(err, backend.ErrNotFound) {
				out[i].gone = true
				return nil
			}
			if err != nil {
				return err
			}
			out[i].o, out[i].stamped = judge(pol, k, info)
			out[i].read = true
			return nil
		})
	}
	return out, g.Wait()
}

func judge(pol *access.Policy, k key.Key, info backend.ObjectInfo) (Object, bool) {
	m := backend.DecodeMeta(info.Metadata)
	eff, stamped, block := pol.ExplainStamp(k, m)
	if !stamped {
		return Object{}, false
	}
	t := Chosen
	if m.KeyGenerated {
		t = Generated
		if !k.LooksGenerated() {
			t = Forged
		}
	}
	return Object{
		Key: k, Block: block, Class: eff.Class, Source: eff.Source, KeyType: t,
		Size: info.Size, LastModified: info.LastModified,
	}, true
}
