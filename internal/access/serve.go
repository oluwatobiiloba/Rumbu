package access

import (
	"mime"
	"strconv"
	"strings"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// ServeHeaders returns Content-Disposition and Cache-Control for an object
// response (C6). Disposition is inline only for class none and a PNG, JPEG,
// WebP or GIF content type; everything else is an attachment. A stored
// filename is added as an RFC 8187 filename* parameter only while the class is
// none or internal (C23).
func ServeHeaders(c backend.Class, contentType, filename string) (disposition, cacheControl string) {
	disposition = "attachment"
	if c == backend.ClassNone && inlineSafe(contentType) {
		disposition = "inline"
	}
	if filename != "" && (c == backend.ClassNone || c == backend.ClassInternal) {
		disposition += "; filename*=UTF-8''" + backend.EncodeFilename(filename)
	}
	return disposition, "private, no-store"
}

// SignedDisposition returns the Content-Disposition of a signed download. It
// is inline only when the token asked for it and ServeHeaders allows it (class
// none and a raster image). The last part of the URL is the token, which a
// browser would use as the file name, so a response that sends no stored name
// says "download" instead.
func SignedDisposition(c backend.Class, contentType, filename string, inline bool) string {
	d, _ := ServeHeaders(c, contentType, filename)
	kind, name, named := strings.Cut(d, ";")
	if !inline {
		kind = "attachment"
	}
	if !named {
		name = ` filename="download"`
	}
	return kind + ";" + name
}

func inlineSafe(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch strings.ToLower(mt) {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return true
	}
	return false
}

// PublicServe is what the public route sets from the object's access state.
type PublicServe struct {
	// Disposition is the Content-Disposition value.
	Disposition string
	// CacheControl is the Cache-Control value.
	CacheControl string
	// Hardened says to add X-Robots-Tag: noindex, nofollow and
	// Referrer-Policy: no-referrer (class pii).
	Hardened bool
}

// PublicHeaders returns the serving headers for a public read of k. eff is the
// Effective the caller already computed. Inline is for the four raster image
// types only, whatever the class; the filename* parameter is added only for
// class none or internal. With a public_cache_ttl, class none may be cached
// by shared caches and anything else only privately; without one it is
// no-store.
func (p *Policy) PublicHeaders(k key.Key, eff Effective, contentType, filename string) PublicServe {
	s := PublicServe{Disposition: "attachment", CacheControl: "no-store", Hardened: eff.Class == backend.ClassPII}
	if inlineSafe(contentType) {
		s.Disposition = "inline"
	}
	if filename != "" && (eff.Class == backend.ClassNone || eff.Class == backend.ClassInternal) {
		s.Disposition += "; filename*=UTF-8''" + backend.EncodeFilename(filename)
	}
	if ttl := p.Evaluate(k).PublicCacheTTL; ttl.Set && ttl.Value >= time.Second {
		scope := "private"
		if eff.Class == backend.ClassNone {
			scope = "public"
		}
		s.CacheControl = scope + ", max-age=" + strconv.FormatInt(int64(ttl.Value/time.Second), 10)
	}
	return s
}
