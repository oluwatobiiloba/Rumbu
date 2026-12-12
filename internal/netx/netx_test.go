//go:build unix

package netx

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

func sockopt(t *testing.T, c net.Conn, opt int) int {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	if err := raw.Control(func(fd uintptr) { v, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, opt) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return v
}

// checkCapped accepts BufferBytes (darwin) or its doubled bookkeeping value (linux).
func checkCapped(t *testing.T, side string, c net.Conn) {
	t.Helper()
	for _, o := range []struct {
		name string
		opt  int
	}{{"SO_RCVBUF", syscall.SO_RCVBUF}, {"SO_SNDBUF", syscall.SO_SNDBUF}} {
		if v := sockopt(t, c, o.opt); v < BufferBytes || v > 2*BufferBytes {
			t.Errorf("%s %s = %d, want between %d and %d", side, o.name, v, BufferBytes, 2*BufferBytes)
		}
	}
}

func TestListenerAndDialerCapBuffers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := Listener(ln)
	t.Cleanup(func() { _ = l.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialed, err := DialContext(&net.Dialer{})(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	srv, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = srv.Close() })

	checkCapped(t, "accepted", srv)
	checkCapped(t, "dialed", dialed)
}

func TestLimitIgnoresNonTCP(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close() })
	t.Cleanup(func() { _ = b.Close() })
	Limit(a) // a net.Pipe end is not TCP: Limit must leave it alone and not panic
	if _, ok := a.(*net.TCPConn); ok {
		t.Fatal("net.Pipe returned a TCP connection")
	}
}
