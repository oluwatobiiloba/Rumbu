package httpapi

import (
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

const (
	// jsonBodyWait is how long a JSON request body may take to arrive.
	jsonBodyWait = 30 * time.Second
	// strayBodyWait is how long a body may take that no handler reads.
	strayBodyWait = 5 * time.Second
	// maxStrayBody is the most of such a body that is read.
	maxStrayBody = 256 << 10
)

// boundBody keeps a client from holding a request open by not sending the body
// it announced. net/http reads the rest of a body before it sends the answer,
// with no time limit of its own, and until then a handler that streams holds
// its connection to the store. A handler that reads a body sets its own limit;
// this one covers the bodies that are left.
func boundBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		rc := http.NewResponseController(w)
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			next.ServeHTTP(w, r)
			_ = rc.SetReadDeadline(time.Now().Add(strayBodyWait))
			return
		}
		// No other method has a body here, and a download must not start
		// before this one is out of the way. The limit is lifted again, because
		// one that passes during the download would cancel it. net/http lifts it
		// too, at the end of a body, but does not promise to.
		_ = rc.SetReadDeadline(time.Now().Add(strayBodyWait))
		n, err := io.CopyN(io.Discard, r.Body, maxStrayBody+1)
		switch {
		case n > maxStrayBody:
			writeProblem(w, r, CodePayloadTooLarge, "This request takes no body.")
		case !errors.Is(err, io.EOF):
			writeBrokenBody(w, r, err)
		default:
			_ = rc.SetReadDeadline(time.Time{})
			next.ServeHTTP(w, r)
		}
	})
}

// writeBrokenBody answers a request whose body did not arrive whole.
func writeBrokenBody(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		w.Header().Set("Connection", "close")
		writeProblem(w, r, CodeClientTimeout, "The request body did not arrive in time.")
		return
	}
	if transfer.IsGone(err) {
		// The access log and metrics see 499. A client that closed only its
		// sending side still reads the answer.
		markGone(r)
	}
	writeProblem(w, r, CodeInvalidRequest, "The request body is malformed or ended early.")
}
