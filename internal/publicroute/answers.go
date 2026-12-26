package publicroute

import (
	"net/http"
	"strconv"
)

// The three fixed answers of ADR 0017 section 4. Their bodies carry no detail
// and no request_id, and end without a newline, as httpapi's writeProblem does.
var (
	body404 = []byte(`{"type":"urn:rumbufs:problem:not_found","title":"Not found","status":404,"code":"not_found"}`)
	body429 = []byte(`{"type":"urn:rumbufs:problem:rate_limited","title":"Too many requests","status":429,"code":"rate_limited"}`)
	body503 = []byte(`{"type":"urn:rumbufs:problem:backend_unavailable","title":"Backend unavailable","status":503,"code":"backend_unavailable"}`)
)

// clearHeader drops every header already set, so a fixed answer carries
// exactly its own headers and nothing from a half-built success response.
func clearHeader(w http.ResponseWriter) {
	h := w.Header()
	for k := range h {
		delete(h, k)
	}
}

func writeFixed(w http.ResponseWriter, status int, body []byte) {
	clearHeader(w)
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if status == http.StatusTooManyRequests {
		h.Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func notFound(w http.ResponseWriter)    { writeFixed(w, http.StatusNotFound, body404) }
func rateLimited(w http.ResponseWriter) { writeFixed(w, http.StatusTooManyRequests, body429) }
func unavailable(w http.ResponseWriter) { writeFixed(w, http.StatusServiceUnavailable, body503) }

// writeEmpty answers 412 or 416: no body, never cached. A 416 also names the
// object's size.
func writeEmpty(w http.ResponseWriter, status int, size int64) {
	clearHeader(w)
	h := w.Header()
	h.Set("Content-Length", "0")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusRequestedRangeNotSatisfiable {
		h.Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
	}
	w.WriteHeader(status)
}

// redirect answers 302 with a link to the store. The link is a secret that
// works for minutes, so nothing may keep the answer or pass it on as a Referer.
func redirect(w http.ResponseWriter, link string) {
	clearHeader(w)
	h := w.Header()
	h.Set("Location", link)
	h.Set("Content-Length", "0")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusFound)
}
