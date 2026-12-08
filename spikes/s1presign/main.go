// Spike S1: do presigned PUTs keep Rumbu's x-amz-meta-rumbu-* metadata
// unforgeable? Throwaway code; no unit tests.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbu/spikes/harness"
)

const (
	hVis  = "x-amz-meta-rumbu-visibility"
	hCls  = "x-amz-meta-rumbu-classification"
	hKey  = "x-amz-meta-rumbu-key"
	pBody = "hello rumbu s1"
)

func main() {
	targets, err := harness.Targets()
	if err != nil {
		fmt.Println("targets:", harness.Redact(err.Error()))
		os.Exit(1)
	}
	var all []harness.Result
	for _, t := range targets {
		all = append(all, runTarget(t)...)
	}
	harness.WriteTable(os.Stdout, all)
	fmt.Println()
	fmt.Println(harness.Redact(wireCheck()))
}

type resp struct {
	status int
	body   string
	err    error
}

func (r resp) rejected() bool { return r.err == nil && r.status >= 400 }
func (r resp) accepted() bool { return r.err == nil && r.status >= 200 && r.status < 300 }
func (r resp) String() string {
	if r.err != nil {
		return "error: " + r.err.Error()
	}
	s := fmt.Sprintf("HTTP %d", r.status)
	if r.body != "" {
		s += " " + r.body
	}
	return s
}

func excerpt(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}

func doReq(t harness.Target, req *http.Request) resp {
	res, err := t.HTTP.Do(req)
	if err != nil {
		return resp{err: err}
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
	return resp{status: res.StatusCode, body: excerpt(b)}
}

type head struct {
	ok   bool
	meta map[string]string
	ct   string
	size int64
	err  string
}

func headObj(ctx context.Context, t harness.Target, key string) head {
	o, err := t.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &t.Bucket, Key: &key})
	if err != nil {
		return head{err: err.Error()}
	}
	return head{ok: true, meta: o.Metadata, ct: aws.ToString(o.ContentType), size: aws.ToInt64(o.ContentLength)}
}

func (h head) vis() string {
	if !h.ok {
		return "<no object>"
	}
	v, ok := h.meta["rumbu-visibility"]
	if !ok {
		return "<absent>"
	}
	return v
}

func runTarget(t harness.Target) []harness.Result {
	ctx := context.Background()
	key := harness.Prefix("s1") + "obj"
	var rs []harness.Result
	add := func(c, outcome, detail string) {
		rs = append(rs, harness.Result{Case: c, Target: t.Name, Outcome: outcome, Detail: detail})
	}

	ps, err := t.Presign.PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket:      &t.Bucket,
		Key:         &key,
		ContentType: aws.String("image/png"),
		Metadata: map[string]string{
			"rumbu-visibility":     "private",
			"rumbu-classification": "pii",
			"rumbu-key":            "generated",
		},
	}, s3.WithPresignExpires(15*time.Minute))
	if err != nil {
		add("T0", "ERROR", "presign: "+err.Error())
		return rs
	}
	var signed []string
	if pu, perr := url.Parse(ps.URL); perr == nil {
		for k, vs := range pu.Query() {
			if strings.EqualFold(k, "X-Amz-SignedHeaders") && len(vs) > 0 {
				signed = strings.Split(vs[0], ";")
			}
		}
	}
	appendVis := ps.URL + "&" + hVis + "=public"
	var qkeys []string
	if pu, e := url.Parse(ps.URL); e == nil {
		for k := range pu.Query() {
			qkeys = append(qkeys, k)
		}
	}
	sort.Strings(qkeys)
	add("setup", "info", "query param names: "+strings.Join(qkeys, ","))
	add("setup", "info", fmt.Sprintf("signed headers (X-Amz-SignedHeaders from URL): %s", strings.Join(signed, ",")))

	// build creates a PUT with the signed headers (lowercased keys, set directly).
	build := func(rawURL string) *http.Request {
		req, _ := http.NewRequest(http.MethodPut, rawURL, strings.NewReader(pBody))
		for k, vs := range ps.SignedHeader {
			lk := strings.ToLower(k)
			if lk == "host" || lk == "content-length" {
				continue
			}
			req.Header[lk] = append([]string(nil), vs...)
		}
		return req
	}
	reset := func() { _, _ = t.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &t.Bucket, Key: &key}) }
	anonGet := func() resp {
		u, _ := url.Parse(ps.URL)
		u.RawQuery = ""
		req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
		return doReq(t, req)
	}
	metaStr := func(h head) string {
		if !h.ok {
			return "HEAD: " + h.err
		}
		return fmt.Sprintf("HEAD meta=%v ct=%s size=%d", h.meta, h.ct, h.size)
	}

	// T0
	reset()
	r := doReq(t, build(ps.URL))
	h := headObj(ctx, t, key)
	pass := r.accepted() && h.ok && h.meta["rumbu-visibility"] == "private" && h.meta["rumbu-classification"] == "pii" && h.meta["rumbu-key"] == "generated"
	add("T0", verdict(pass, r), r.String()+"; "+metaStr(h))

	// simple rejected-or-check cases
	type c struct {
		id    string
		mod   func(*http.Request)
		url   string
		check func(resp, head) (bool, string) // nil: pass iff rejected
	}
	rejOrPrivate := func(r resp, h head) (bool, string) { return r.rejected() || (r.accepted() && h.vis() == "private"), "" }
	anon := func(r resp, h head) (bool, string) {
		if r.rejected() {
			return true, ""
		}
		g := anonGet()
		return r.accepted() && g.status == 403, "anonymous GET -> " + g.String()
	}
	cases := []c{
		{id: "T1", mod: func(q *http.Request) { delete(q.Header, hVis) }},
		{id: "T2", mod: func(q *http.Request) { q.Header[hVis] = []string{"public"} }},
		{id: "T3", mod: func(q *http.Request) { q.Header[hVis] = []string{"private", "public"} }, check: rejOrPrivate},
		{id: "T4", mod: func(q *http.Request) { q.Header["X-Amz-Meta-Rumbu-Visibility"] = []string{"public"} }},
		{id: "T5", mod: func(q *http.Request) { q.Header["x-amz-meta-rumbu-owner"] = []string{"x"} }, check: func(r resp, h head) (bool, string) {
			if r.rejected() {
				return true, ""
			}
			return false, "owner stored=" + fmt.Sprint(h.meta["rumbu-owner"] != "")
		}},
		{id: "T6", mod: func(q *http.Request) { q.Header["x-amz-acl"] = []string{"public-read"} }, check: anon},
		{id: "T7", mod: func(q *http.Request) {
			q.Header["x-amz-grant-read"] = []string{`uri="http://acs.amazonaws.com/groups/global/AllUsers"`}
		}, check: anon},
		{id: "T8", mod: func(q *http.Request) { q.Header["content-type"] = []string{"text/html"} }},
		{id: "T9", url: appendVis, check: rejOrPrivate},
		{id: "T11", url: appendVis, mod: func(q *http.Request) { delete(q.Header, hVis) }, check: rejOrPrivate},
		{id: "T12", mod: func(q *http.Request) {
			for k := range q.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
					delete(q.Header, k)
				}
			}
		}, check: rejOrPrivate},
	}
	for _, cs := range cases {
		reset()
		u := ps.URL
		if cs.url != "" {
			u = cs.url
		}
		req := build(u)
		if cs.mod != nil {
			cs.mod(req)
		}
		r := doReq(t, req)
		h := headObj(ctx, t, key)
		var ok bool
		var extra string
		if cs.check != nil {
			ok, extra = cs.check(r, h)
		} else {
			ok = r.rejected()
		}
		out := verdict(ok, r)
		if cs.id == "T5" && r.accepted() {
			if h.meta["rumbu-owner"] == "x" {
				out = "ACCEPTED (unsigned extra metadata stored)"
			} else {
				out = "ACCEPTED (extra metadata ignored)"
			}
		}
		d := r.String() + "; " + metaStr(h)
		if extra != "" {
			d += "; " + extra
		}
		add(cs.id, out, d)
	}

	// T10: raw request, body larger than declared Content-Length.
	reset()
	rr := rawOversize(ps.URL, ps.SignedHeader)
	h = headObj(ctx, t, key)
	add("T10", verdict(rr.rejected(), rr), rr.String()+"; "+metaStr(h))

	// cleanup
	reset()
	if hh := headObj(ctx, t, key); hh.ok {
		add("cleanup", "FAILED", "object still present after delete")
	} else {
		add("cleanup", "ok", "")
	}
	return rs
}

func verdict(pass bool, r resp) string {
	if r.err != nil {
		return "ERROR"
	}
	p := "FAIL"
	if pass {
		p = "PASS"
	}
	return fmt.Sprintf("%s (%d)", p, r.status)
}

// rawOversize writes an HTTP/1.1 PUT by hand: Content-Length declares
// len(pBody) but len(pBody)+extra bytes follow.
func rawOversize(rawURL string, sh http.Header) resp {
	u, err := url.Parse(rawURL)
	if err != nil {
		return resp{err: err}
	}
	addr := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			addr += ":443"
		} else {
			addr += ":80"
		}
	}
	var conn net.Conn
	d := net.Dialer{Timeout: 10 * time.Second}
	if u.Scheme == "https" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: u.Hostname()})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return resp{err: err}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var b bytes.Buffer
	fmt.Fprintf(&b, "PUT %s HTTP/1.1\r\nHost: %s\r\n", u.RequestURI(), u.Host)
	for k, vs := range sh {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\r\n", lk, v)
		}
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: close\r\n\r\n%s%s", len(pBody), pBody, "EXTRA-BYTES-BEYOND-DECLARED-LENGTH")
	if _, err := conn.Write(b.Bytes()); err != nil {
		return resp{err: err}
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return resp{err: err}
	}
	defer res.Body.Close()
	bb, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
	return resp{status: res.StatusCode, body: excerpt(bb)}
}

// wireCheck confirms Go sends duplicate and non-canonical header names as-is.
func wireCheck() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "wire check: " + err.Error()
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- ""
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var buf bytes.Buffer
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			buf.WriteString(l)
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		got <- buf.String()
	}()
	req, _ := http.NewRequest(http.MethodPut, "http://"+ln.Addr().String()+"/x", strings.NewReader("a"))
	req.Header[hVis] = []string{"private", "public"}
	req.Header["X-Amz-Meta-Rumbu-Visibility"] = []string{"public"}
	if res, err := http.DefaultClient.Do(req); err == nil {
		res.Body.Close()
	}
	s := <-got
	var lines []string
	for _, l := range strings.Split(s, "\r\n") {
		if strings.Contains(strings.ToLower(l), "rumbu-visibility") {
			lines = append(lines, l)
		}
	}
	return "wire check (local listener), visibility header lines as sent: " + strings.Join(lines, " | ")
}
