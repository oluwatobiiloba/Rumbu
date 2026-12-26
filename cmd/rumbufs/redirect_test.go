package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRedirectLink runs the whole server with the real driver. The link of a
// redirect leads to the configured address whatever the request says, it works
// without a credential, it lives as long as the limits allow, and no part of
// it reaches a log, an audit line or a metric.
func TestRedirectLink(t *testing.T) {
	for name, tc := range map[string]struct {
		extra, tokens string
		host, seconds string
	}{
		"store address":  {"", "", "", "300"},
		"public address": {"    presign_endpoint: https://files.example.com\n", "", "files.example.com", "300"},
		"shorter cap":    {"", "tokens:\n  ttl_cap:\n    none: 2m\n", "", "120"},
		"shorter rule":   {"RULE", "", "", "60"},
	} {
		t.Run(name, func(t *testing.T) {
			wire := newS3Wire(t)
			rule := ""
			if tc.extra == "RULE" {
				tc.extra, rule = "", "        signed_url_max_ttl: 1m\n"
			}
			if tc.host == "" {
				tc.host = strings.TrimPrefix(wire.URL, "http://")
			}
			doc := fmt.Sprintf(`dev: true
server:
  addr: 127.0.0.1:0
log:
  level: debug
%sstores:
  files:
    preset: aws
    bucket: %s
    region: eu-west-1
    endpoint: %s
    path_style: true
    access_key_id: %s
    secret_access_key: %s
%s    rules:
      - match: "**"
        public_redirect: true
%s`, tc.tokens, wireBucket, wire.URL, canaryAKID, canarySecret, tc.extra, rule)
			path := filepath.Join(t.TempDir(), "rumbufs.yaml")
			if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			n := &node{out: &syncBuf{}, errOut: &syncBuf{}, done: make(chan int, 1)}
			n.launch(t, nil, nil, "--config", path)

			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			secrets := []string{canarySecret, canaryAKID, "X-Amz-"}
			for _, k := range []string{"app.zip", "@evil.example/a", "http://evil.example/a", "/evil.example/a", "a b/ü#?.zip"} {
				wire.f.PutRaw(k, []byte("hello"), map[string]string{"rumbufs-visibility": "public"})
				segs := strings.Split(k, "/")
				for i := range segs {
					segs[i] = url.PathEscape(segs[i])
				}
				r, err := http.NewRequest(http.MethodGet, n.url("/p/files/"+strings.Join(segs, "/")), nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Host = "evil.example"
				for h, v := range map[string]string{"X-Forwarded-Host": "evil.example", "Forwarded": "host=evil.example;proto=http", "X-Forwarded-Proto": "ftp", "X-Original-Host": "evil.example"} {
					r.Header.Set(h, v)
				}
				resp, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				u, err := url.Parse(resp.Header.Get("Location"))
				if err != nil || resp.StatusCode != http.StatusFound {
					t.Fatalf("%q: %d (%v)", k, resp.StatusCode, err)
				}
				if u.Host != tc.host || u.User != nil || u.Path != "/"+wireBucket+"/"+k {
					t.Errorf("%q: the link leads to %s%s, want %s", k, u.Host, u.Path, tc.host)
				}
				if got := u.Query().Get("X-Amz-Expires"); got != tc.seconds {
					t.Errorf("%q: the link lives %s seconds, want %s", k, got, tc.seconds)
				}
				sig := u.Query().Get("X-Amz-Signature")
				if len(sig) != 64 {
					t.Fatalf("%q: no signature", k)
				}
				secrets = append(secrets, sig, sig[16:48])
				if name != "store address" {
					continue
				}
				got, err := http.Get(u.String())
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(got.Body)
				_ = got.Body.Close()
				if err != nil || got.StatusCode != 200 || string(b) != "hello" {
					t.Errorf("%q: the link gives %d %q (%v)", k, got.StatusCode, b, err)
				}
			}
			metrics := n.req(t, http.MethodGet, "/metrics", nil)
			b, err := io.ReadAll(metrics.Body)
			_ = metrics.Body.Close()
			if err != nil || !strings.Contains(string(b), "rumbufs_public_redirects_total 5\n") {
				t.Errorf("the metric does not count 5 redirects (%v)", err)
			}
			n.cancel()
			n.wait(t)
			for _, s := range secrets {
				for where, text := range map[string]string{"stdout": n.out.String(), "stderr": n.errOut.String(), "metrics": string(b)} {
					if strings.Contains(text, s) {
						t.Errorf("a part of the link or a key is in %s", where)
					}
				}
			}
		})
	}
}
