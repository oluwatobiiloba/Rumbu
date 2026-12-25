// Package netx caps the kernel buffers of RumbuFS's TCP connections.
//
// Linux grows a socket's send and receive buffers on its own (up to tcp_wmem and
// tcp_rmem, several MiB each), and cgroup v2 charges that memory to the container.
// With 16 concurrent uploads, buffers that grew while an upload waited for part
// budget could add tens of MiB on top of the 64 MiB part budget and get a
// 128 MiB container OOM-killed. Setting SO_RCVBUF and SO_SNDBUF fixes each
// buffer's size and turns that growth off, so kernel memory per connection stays
// bounded (ADR 0013; ruling R79).
package netx

import (
	"context"
	"net"
)

// BufferBytes is the SO_RCVBUF and SO_SNDBUF value set on every connection.
// Linux doubles it for bookkeeping, so one direction of one socket holds at most
// about 2 × BufferBytes. A window of this size still moves about 250 MB/s per
// connection at 1 ms round-trip time.
const BufferBytes = 256 << 10

// Limit sets both kernel buffers of c to BufferBytes when c is a TCP connection.
// Errors are ignored: a platform that refuses the option keeps its defaults.
func Limit(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetReadBuffer(BufferBytes)
	_ = tc.SetWriteBuffer(BufferBytes)
}

type listener struct{ net.Listener }

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		Limit(c)
	}
	return c, err
}

// Listener wraps ln so every accepted connection gets Limit.
func Listener(ln net.Listener) net.Listener { return listener{ln} }

// DialContext wraps d.DialContext so every new connection gets Limit.
func DialContext(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err == nil {
			Limit(c)
		}
		return c, err
	}
}
