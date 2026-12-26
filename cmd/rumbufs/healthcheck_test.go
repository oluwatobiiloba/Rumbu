package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	env := []string{"RUMBUFS_SERVER__ADDR=" + srv.Listener.Addr().String()}
	check := func(env []string) int {
		var out, errOut bytes.Buffer
		return run(context.Background(), []string{"healthcheck"}, env, &out, &errOut)
	}
	if code := check(env); code != 0 {
		t.Fatalf("200: exit %d", code)
	}
	status = http.StatusServiceUnavailable
	if code := check(env); code != 1 {
		t.Fatalf("503: exit %d", code)
	}
	// A wildcard host is probed on loopback.
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	status = http.StatusOK
	if code := check([]string{"RUMBUFS_SERVER__ADDR=0.0.0.0:" + port}); code != 0 {
		t.Fatalf("0.0.0.0: exit %d", code)
	}
	if code := check([]string{"RUMBUFS_SERVER__ADDR=:" + port}); code != 0 {
		t.Fatalf("empty host: exit %d", code)
	}
	// A closed port.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	if code := check([]string{"RUMBUFS_SERVER__ADDR=" + addr}); code != 1 {
		t.Fatalf("closed port: exit %d", code)
	}
}
