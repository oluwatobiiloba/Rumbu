package main

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
)

// TestListingThatIsNone: a store, or a proxy in front of it, that answers a
// listing with a 200 and something else must not look like an empty folder
// (ADR 0014 section 3, R246). The driver is the real one.
func TestListingThatIsNone(t *testing.T) {
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const empty = `<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`
	var body string
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("list-type") {
			_, _ = io.WriteString(w, body)
		}
	}))
	t.Cleanup(store.Close)
	const p = "RUMBUFS_STORES__FILES__"
	n := &node{apiKey: apiKey, out: &syncBuf{}, errOut: &syncBuf{}, done: make(chan int, 1)}
	n.launch(t, []string{
		"RUMBUFS_DEV=true", "RUMBUFS_SERVER__ADDR=127.0.0.1:0",
		"RUMBUFS_API_KEYS__TEST__HASH=" + stored, "RUMBUFS_API_KEYS__TEST__PREFIXES=*", "RUMBUFS_API_KEYS__TEST__STORES=files",
		"RUMBUFS_API_KEYS__TEST__SCOPES=objects:read",
		p + "PRESET=aws", p + "BUCKET=" + wireBucket, p + "REGION=eu-west-1", p + "ENDPOINT=" + store.URL, p + "PATH_STYLE=true",
		p + "ACCESS_KEY_ID=AKID", p + "SECRET_ACCESS_KEY=secretsecret",
	}, nil)
	for _, query := range []string{"", "?prefix=a/", "?sort=name"} {
		for _, tc := range []struct {
			body, code string
			status     int
		}{
			{empty, `"entries":[]`, http.StatusOK},
			{"", `"code":"backend_unavailable"`, http.StatusServiceUnavailable},
			{"<html><body>Welcome</body></html>", `"code":"backend_unavailable"`, http.StatusServiceUnavailable},
		} {
			body = tc.body
			resp := n.req(t, http.MethodGet, "/v1/stores/files/objects"+query, nil)
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != tc.status || !strings.Contains(string(b), tc.code) {
				t.Errorf("%q, the store says %q: %d %s (%v), want %d", query, tc.body, resp.StatusCode, b, err, tc.status)
			}
		}
	}
}
