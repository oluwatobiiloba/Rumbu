//go:build compat

package compat

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"
)

// largeSize is over 5 GB, the most one copy or one PUT can take.
const largeSize = 6 << 30

// pattern fills b with the bytes of the large file from offset off on. Every 8
// bytes depend on their place, so a part that is missing, doubled or in the
// wrong place shows. off and len(b) are multiples of 8.
func pattern(b []byte, off int64) {
	for i := 0; i < len(b); i += 8 {
		x := uint64(off+int64(i)) + 0x9e3779b97f4a7c15 //nolint:gosec // an offset is not negative.
		x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
		x = (x ^ x>>27) * 0x94d049bb133111eb
		binary.LittleEndian.PutUint64(b[i:], x^x>>31)
	}
}

// TestLargeUpload stores a 6 GiB file through presigned part URLs. It is slow
// and costs traffic, so it runs only with RUMBUFS_COMPAT_LARGE=1.
func TestLargeUpload(t *testing.T) {
	if os.Getenv("RUMBUFS_COMPAT_LARGE") != "1" {
		t.Skip("RUMBUFS_COMPAT_LARGE is not 1")
	}
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			rec(t, target, "HTTP-MULTIPART-6G", "presign")
			needs(t, target, "presign")
			httpLarge(t, &httpEnv{target: target, srv: httpServer(t), sdk: sdkClient(t, target), bucket: env(t, target, "BUCKET")})
		})
	}
}

func httpLarge(t *testing.T, e *httpEnv) {
	k := testKey(t, "large-"+newUUID(t))
	body := map[string]any{"key": k, "size": int64(largeSize), "visibility": "public", "classification": "none"}
	e.wantProblem(t, "a public file that one copy cannot publish", e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/multipart", jsonHdr, e.jsonBody(t, body)),
		http.StatusNotImplemented, "requires_index")

	// A pii token lives for 15 minutes at most, too short for a slow line.
	m := e.startMultipart(t, k, largeSize, map[string]any{"classification": "internal", "ttl_seconds": 6 * 60 * 60})
	list := e.sendLarge(t, m)
	r := e.completeParts(t, m, list)
	e.want(t, "complete", r, http.StatusOK)
	if info := decode[objectInfo](t, r); info.Key != k || info.Size != largeSize {
		t.Errorf("complete says %d bytes, want %d", info.Size, int64(largeSize))
	}
	e.wantAccess(t, "large upload", k, "private", "internal", "object")

	// Read 16 bytes around every place where two parts meet, and both ends.
	want := make([]byte, 16)
	for n := range len(list) + 1 {
		from := min(max(int64(n)*m.PartSize-8, 0), largeSize-16)
		pattern(want, from)
		r := e.call(t, http.MethodGet, e.objectPath(k), map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", from, from+15)}, nil)
		if r.status != http.StatusPartialContent || !bytes.Equal(r.body, want) {
			t.Fatalf("the bytes at the end of part %d: status %d, match %v", n, r.status, bytes.Equal(r.body, want))
		}
	}
}

// sendLarge stores every part of the large file, four at a time, and returns the
// list for complete.
func (e *httpEnv) sendLarge(t *testing.T, m multipartUpload) []partETag {
	t.Helper()
	count := int((largeSize + m.PartSize - 1) / m.PartSize)
	numbers := make([]int, count)
	for i := range numbers {
		numbers[i] = i + 1
	}
	urls := e.partURLs(t, m, numbers)
	list := make([]partETag, count)
	next := make(chan int)
	failed := make(chan string, 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			buf := make([]byte, m.PartSize)
			for i := range next {
				off := int64(i) * m.PartSize
				b := buf[:min(m.PartSize, largeSize-off)]
				pattern(b, off)
				etag, status := "", 0
				for range 3 { // as a client would: over hundreds of requests, one fails.
					if s, hdr, _, err := send(http.MethodPut, urls[i].URL, urls[i].Headers, b); err == nil {
						if status = s; s == http.StatusOK {
							etag = hdr.Get("ETag")
							break
						}
					}
				}
				if etag == "" {
					failed <- fmt.Sprintf("part %d of %d was not stored: last status %d", i+1, count, status)
					return
				}
				list[i] = partETag{i + 1, etag}
			}
		})
	}
	var problem string
	for i := 0; i < count && problem == ""; i++ {
		select {
		case next <- i:
		case problem = <-failed:
		}
	}
	close(next)
	wg.Wait()
	if problem == "" && len(failed) > 0 {
		problem = <-failed
	}
	if problem != "" {
		t.Fatal(problem)
	}
	return list
}
