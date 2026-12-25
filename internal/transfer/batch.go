package transfer

import (
	"context"
	"sync"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// deleteWorkers is how many keys DeleteMany deletes at once.
const deleteWorkers = 8

// DeleteOutcome is the result for one key of DeleteMany. Existing is nil
// when the object was already gone.
type DeleteOutcome struct {
	Key      key.Key
	Existing *backend.ObjectInfo
	Err      error
}

// DeleteMany deletes each distinct key once, with up to eight in flight. The
// outcomes come back in the order the keys first appear.
func (s *Service) DeleteMany(ctx context.Context, be backend.Backend, keys []key.Key) []DeleteOutcome {
	seen := make(map[key.Key]bool, len(keys))
	out := make([]DeleteOutcome, 0, len(keys))
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			out = append(out, DeleteOutcome{Key: k})
		}
	}
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(deleteWorkers, len(out)) {
		wg.Go(func() {
			for i := range next {
				out[i].Existing, out[i].Err = s.deleteOne(ctx, be, out[i].Key)
			}
		})
	}
	for i := range out {
		next <- i
	}
	close(next)
	wg.Wait()
	return out
}

// deleteOne is Delete for a worker: nothing above a goroutine recovers, so a
// panic would end the process.
func (s *Service) deleteOne(ctx context.Context, be backend.Backend, k key.Key) (existing *backend.ObjectInfo, err error) {
	defer func() {
		if recover() != nil {
			existing, err = nil, ErrWorkerPanic
		}
	}()
	return s.Delete(ctx, be, k)
}
