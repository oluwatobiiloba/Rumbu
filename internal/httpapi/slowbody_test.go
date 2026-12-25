package httpapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

// pipeListener hands out the server ends of in-memory connections, so that a
// synctest bubble controls every deadline.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { close(l.done); return nil }
func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "tcp" }
func (pipeAddr) String() string  { return "192.0.2.10:4000" }

// addrConn gives a pipe the address of a client.
type addrConn struct{ net.Conn }

func (addrConn) RemoteAddr() net.Addr { return pipeAddr{} }

// streams counts the object bodies that are open. As with a real store, a body
// ends with the context of its request.
type streams struct {
	backend.Backend
	open atomic.Int32
	// headTakes delays every HEAD, which then fails.
	headTakes time.Duration
}

type stream struct {
	io.ReadCloser
	s   *streams
	ctx context.Context //nolint:containedctx // what a response body does.
}

func (b stream) Close() error { b.s.open.Add(-1); return b.ReadCloser.Close() }

func (b stream) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	return b.ReadCloser.Read(p)
}

func (s *streams) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if s.headTakes > 0 {
		time.Sleep(s.headTakes)
		return backend.ObjectInfo{}, &backend.Error{Op: "Head", Kind: backend.ErrUnavailable}
	}
	return s.Backend.Head(ctx, k, c)
}

func (s *streams) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	obj, err := s.Backend.Get(ctx, k, o)
	if err == nil {
		s.open.Add(1)
		obj.Body = stream{obj.Body, s, ctx}
	}
	return obj, err
}

// onWire runs f in a bubble with a real server; dial opens a connection to it.
func onWire(t *testing.T, f func(t *testing.T, hn *harness, st *streams, dial func() net.Conn)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		hn := newHarness(t) // directHarness has a real listener, which a bubble cannot wait for.
		hn.entries[0].Scopes = append(hn.entries[0].Scopes, auth.AccessWrite)
		hn.rebuild()
		hn.mem.PutRaw("pub", make([]byte, 1<<20), map[string]string{"rumbufs-v": "1", "rumbufs-visibility": "public", "rumbufs-id": accID})
		st := &streams{Backend: hn.mem}
		hn.deps.Stores["files"] = st
		l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
		srv := &http.Server{Handler: New(hn.deps), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(l) }()
		defer func() { // also after a Fatal, or the bubble reports a deadlock instead.
			_ = srv.Close()
			if err := <-served; !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("serve: %v", err)
			}
			time.Sleep(time.Second) // net/http lingers on a connection it closes early.
		}()
		f(t, hn, st, func() net.Conn {
			client, server := net.Pipe()
			l.conns <- addrConn{server}
			t.Cleanup(func() { _ = client.Close() })
			return client
		})
	})
}

// TestUnsentBody: a client that announces a body and does not send it gets its
// answer, and holds nothing of the store until then.
func TestUnsentBody(t *testing.T) {
	onWire(t, func(t *testing.T, hn *harness, st *streams, dial func() net.Conn) {
		tok, _, err := hn.tokens.Ring.MintUpload(token.Upload{ID: accID, Store: "files", Mode: token.Direct, Key: mustKey(t, "up"), ObjectID: accID, MaxBytes: 5}, 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, request string
			auth          bool
			status        int
			within        time.Duration
		}{
			{"public file", "GET /p/files/pub", false, 408, strayBodyWait},
			{"health", "GET /health", false, 408, strayBodyWait},
			{"download link", "GET /v1/d/x", false, 408, strayBodyWait},
			{"no such route", "DELETE /nothing", false, 408, strayBodyWait},
			{"bad upload token", "POST /v1/u/garbage", false, 401, strayBodyWait},
			{"no API key", "POST /v1/stores/files/copy", false, 401, strayBodyWait},
			{"complete, body ignored", "POST /v1/u/" + tok + "/complete", false, 404, strayBodyWait},
			{"JSON body", "POST /v1/stores/files/copy", true, 408, jsonBodyWait + strayBodyWait},
			{"JSON body of a PATCH", "PATCH /v1/stores/files/access/pub", true, 408, jsonBodyWait + strayBodyWait},
		} {
			c := dial()
			credential := ""
			if tc.auth {
				credential = "Authorization: " + hn.bearer() + "\r\n"
			}
			start := time.Now()
			go func() {
				_, _ = fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: x\r\n%sContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{", tc.request, credential)
			}()
			synctest.Wait()
			if n := st.open.Load(); n != 0 {
				t.Errorf("%s: %d store streams are held", tc.name, n)
			}
			r, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Errorf("%s: no answer: %v", tc.name, err)
				continue
			}
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			if took := time.Since(start); r.StatusCode != tc.status || took > tc.within {
				t.Errorf("%s: %d after %v, want %d within %v", tc.name, r.StatusCode, took, tc.status, tc.within)
			}
			_ = c.Close()
		}
	})
}

// TestBodyLimitIsLifted: the limits end with the body. Neither a long download
// after a GET with a body nor a slow handler after a JSON body is cut off, and
// the connection serves the next request.
func TestBodyLimitIsLifted(t *testing.T) {
	onWire(t, func(t *testing.T, hn *harness, st *streams, dial func() net.Conn) {
		c := dial()
		br := bufio.NewReader(c)
		for range 2 {
			go func() {
				_, _ = io.WriteString(c, "GET /p/files/pub HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
			}()
			r, err := http.ReadResponse(br, nil)
			if err != nil || r.StatusCode != 200 {
				t.Fatalf("GET = %v, %v", r, err)
			}
			time.Sleep(3 * strayBodyWait) // a slow reader, within WriteIdle.
			if n, err := io.Copy(io.Discard, r.Body); err != nil || n != 1<<20 {
				t.Fatalf("read %d bytes, %v", n, err)
			}
			_ = r.Body.Close()
			time.Sleep(3 * strayBodyWait)
		}

		st.headTakes = 2 * jsonBodyWait
		body := `{"source_key":"pub","destination_key":"copy"}`
		go func() {
			_, _ = fmt.Fprintf(c, "POST /v1/stores/files/copy HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", hn.bearer(), len(body), body)
		}()
		r, err := http.ReadResponse(br, nil)
		if err != nil || r.StatusCode != 503 {
			t.Fatalf("a copy that fails late = %v, %v", r, err)
		}
		_ = r.Body.Close()
	})
}

// TestStrayBodyTooLarge: a body nobody asked for is not read without end.
func TestStrayBodyTooLarge(t *testing.T) {
	hn := newHarness(t)
	for size, want := range map[int]int{1: 200, maxStrayBody: 200, maxStrayBody + 1: 413} {
		w := httptest.NewRecorder()
		hn.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", strings.NewReader(strings.Repeat("x", size))))
		if w.Code != want {
			t.Errorf("%d bytes: %d, want %d", size, w.Code, want)
		}
	}
}
