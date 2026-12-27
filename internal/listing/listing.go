package listing

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const providerPage = 1000

// Request is one listing call. Sort is "", "name", "size" or "modified".
type Request struct {
	Store     string
	Prefix    key.Prefix
	Delimiter string
	Limit     int // values below 1 or above 1000 mean 1000
	Sort      string
	Desc      bool
	Cursor    string
}

// Entry is a file or a folder. Prefix is set for a folder, Key for a file.
type Entry struct {
	Folder       bool
	Key          key.Key
	Prefix       key.Prefix
	Size         int64
	ETag         string
	LastModified time.Time
}

// Page is one page of entries. NextCursor is empty on the last page and is
// never set on an empty page.
type Page struct {
	Entries    []Entry
	NextCursor string
}

// Limits are the walk guards: HopLimit provider calls in total for a
// default listing, SortedCalls provider calls and SortCap entries in sorted mode.
type Limits struct{ HopLimit, SortedCalls, SortCap int }

// Hooks report omitted entries and guard trips. Either may be nil.
type Hooks struct {
	Omitted   func(store, reason string, n int)
	GuardTrip func(ctx context.Context, store, guard string)
}

// Service lists through a backend.
type Service struct {
	c *Codec
	l Limits
	h Hooks
}

// NewService returns a Service.
func NewService(c *Codec, l Limits, h Hooks) *Service { return &Service{c: c, l: l, h: h} }

// walk is the state of one request's provider calls.
type walk struct {
	s       *Service
	be      backend.Backend
	r       Request
	sorted  bool
	calls   int
	seen    map[string]bool
	omitted map[string]int
}

func (w *walk) trip(ctx context.Context, guard string) error {
	if w.s.h.GuardTrip != nil {
		w.s.h.GuardTrip(ctx, w.r.Store, guard)
	}
	return withReason(ErrListGuard, guard)
}

func (w *walk) report() {
	if w.s.h.Omitted == nil {
		return
	}
	for _, reason := range []string{"reserved", "invalid"} {
		if n := w.omitted[reason]; n > 0 {
			w.s.h.Omitted(w.r.Store, reason, n)
		}
	}
}

// fetch makes one provider call and applies the guards. entries are the
// listable entries of the page, unsorted.
func (w *walk) fetch(ctx context.Context, token string, maxKeys int) (entries []Entry, next string, truncated bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, "", false, err
	}
	w.calls++
	if w.sorted && w.calls > w.s.l.SortedCalls {
		return nil, "", false, w.trip(ctx, "page_cap")
	}
	pg, err := w.be.List(ctx, backend.ListOptions{
		Prefix: w.r.Prefix, Delimiter: w.r.Delimiter, Token: token, MaxKeys: int32(maxKeys), //nolint:gosec // at most 1000.
	})
	if err != nil {
		if errors.Is(err, backend.ErrInvalidToken) {
			if w.calls == 1 {
				return nil, "", false, withReason(ErrCursorInvalid, "provider")
			}
			// The token is not the client's: the provider made it a moment ago.
			return nil, "", false, &backend.Error{Op: "List", Kind: backend.ErrUnavailable, Cause: "the store refused its own continuation token"}
		}
		return nil, "", false, err
	}
	if pg.Truncated {
		if pg.NextToken == "" {
			return nil, "", false, w.trip(ctx, "truncated_without_token")
		}
		if w.seen[pg.NextToken] {
			return nil, "", false, w.trip(ctx, "repeated_token")
		}
		w.seen[pg.NextToken] = true
	}
	caps := w.be.Capabilities()
	for _, o := range pg.Objects {
		k, err := key.Parse(o.Key)
		switch {
		case err != nil || !caps.KeepsApart(k): // no request can name it.
			w.omitted["invalid"]++
		case k.IsReserved():
			w.omitted["reserved"]++
		default:
			entries = append(entries, Entry{Key: k, Size: o.Size, ETag: o.ETag, LastModified: o.LastModified})
		}
	}
	for _, f := range pg.Prefixes {
		p, err := key.ParsePrefix(f)
		switch {
		case err != nil || p.IsEmpty() || !caps.KeepsApart(p):
			w.omitted["invalid"]++
		case p.IsReserved():
			w.omitted["reserved"]++
		default:
			entries = append(entries, Entry{Folder: true, Prefix: p})
		}
	}
	return entries, pg.NextToken, pg.Truncated, nil
}

func entryName(e Entry) string {
	if e.Folder {
		return e.Prefix.Raw()
	}
	return e.Key.Raw()
}

// List returns one page of the listing.
func (s *Service) List(ctx context.Context, be backend.Backend, r Request) (Page, error) {
	if r.Limit < 1 || r.Limit > providerPage {
		r.Limit = providerPage
	}
	w := &walk{s: s, be: be, r: r, seen: map[string]bool{}, omitted: map[string]int{}}
	defer w.report()
	switch r.Sort {
	case "":
		return w.listDefault(ctx)
	case "name", "size", "modified":
		w.sorted = true
		return w.listSorted(ctx)
	}
	return Page{}, errors.New("listing: unknown sort")
}

func (w *walk) binding() Binding {
	b := Binding{Store: w.r.Store, Prefix: w.r.Prefix.Raw(), Delim: w.r.Delimiter, Sort: w.r.Sort}
	if w.sorted {
		b.Order = "asc"
		if w.r.Desc {
			b.Order = "desc"
		}
	}
	return b
}

func (w *walk) listDefault(ctx context.Context) (Page, error) {
	token := ""
	if w.r.Cursor != "" {
		pt, err := w.s.c.Decode(w.r.Cursor, w.binding())
		if err != nil {
			return Page{}, err
		}
		if err := json.Unmarshal(pt, &token); err != nil || token == "" {
			return Page{}, withReason(ErrCursorInvalid, "json")
		}
		w.seen[token] = true
	}
	for {
		entries, next, truncated, err := w.fetch(ctx, token, w.r.Limit)
		if err != nil {
			return Page{}, err
		}
		if len(entries) == 0 && truncated {
			if w.calls >= w.s.l.HopLimit { // at most HopLimit provider calls in total
				return Page{}, w.trip(ctx, "hop_limit")
			}
			token = next
			continue
		}
		slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(entryName(a), entryName(b)) })
		page := Page{Entries: entries}
		if truncated {
			pt, err := marshal(next)
			if err != nil {
				return Page{}, errors.New("listing: cursor encode failed")
			}
			if page.NextCursor, err = w.s.c.Encode(w.binding(), pt); err != nil {
				return Page{}, err
			}
		}
		return page, nil
	}
}

// pos is a sorted-mode keyset position: [group, value, key].
type pos struct {
	group int
	value int64
	key   string
}

func (w *walk) posOf(e Entry) pos {
	p := pos{key: entryName(e)}
	if e.Folder {
		return p
	}
	p.group = 1
	switch w.r.Sort {
	case "size":
		p.value = e.Size
	case "modified":
		p.value = e.LastModified.UnixNano()
	}
	return p
}

// cmp orders folders (0) before files (1), then by value, then by key bytes.
// desc negates the value and key comparison inside a group, never the group order.
func cmp(a, b pos, desc bool) int {
	if a.group != b.group {
		return a.group - b.group
	}
	c := 0
	switch {
	case a.value < b.value:
		c = -1
	case a.value > b.value:
		c = 1
	default:
		c = strings.Compare(a.key, b.key)
	}
	if desc {
		return -c
	}
	return c
}

func decodePos(pt json.RawMessage) (pos, bool) {
	var parts []json.RawMessage
	var p pos
	if json.Unmarshal(pt, &parts) != nil || len(parts) != 3 ||
		json.Unmarshal(parts[0], &p.group) != nil ||
		json.Unmarshal(parts[1], &p.value) != nil ||
		json.Unmarshal(parts[2], &p.key) != nil || (p.group != 0 && p.group != 1) {
		return pos{}, false
	}
	return p, true
}

func (w *walk) listSorted(ctx context.Context) (Page, error) {
	var after *pos
	if w.r.Cursor != "" {
		pt, err := w.s.c.Decode(w.r.Cursor, w.binding())
		if err != nil {
			return Page{}, err
		}
		p, ok := decodePos(pt)
		if !ok {
			return Page{}, withReason(ErrCursorInvalid, "json")
		}
		after = &p
	}
	var all []Entry
	token := ""
	for {
		entries, next, truncated, err := w.fetch(ctx, token, providerPage)
		if err != nil {
			return Page{}, err
		}
		all = append(all, entries...)
		if len(all) > w.s.l.SortCap {
			return Page{}, ErrSortRequiresIndex
		}
		if !truncated {
			break
		}
		token = next
	}
	slices.SortFunc(all, func(a, b Entry) int { return cmp(w.posOf(a), w.posOf(b), w.r.Desc) })
	start := 0
	if after != nil {
		start, _ = slices.BinarySearchFunc(all, *after, func(e Entry, p pos) int {
			if c := cmp(w.posOf(e), p, w.r.Desc); c != 0 {
				return c
			}
			return -1 // equal position: the entry itself is not after it
		})
	}
	rest := all[start:]
	if len(rest) <= w.r.Limit {
		return Page{Entries: rest}, nil
	}
	page := Page{Entries: rest[:w.r.Limit]}
	last := w.posOf(page.Entries[len(page.Entries)-1])
	pt, err := marshal([]any{last.group, last.value, last.key})
	if err != nil {
		return Page{}, errors.New("listing: cursor encode failed")
	}
	page.NextCursor, err = w.s.c.Encode(w.binding(), pt)
	return page, err
}
