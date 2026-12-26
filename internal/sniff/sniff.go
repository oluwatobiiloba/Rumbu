// Package sniff compares the type a file was sent as with its first bytes, so
// that a script cannot pass as an image (ADR 0003, R191).
package sniff

import (
	"bytes"
	"net/http"
	"regexp"
	"strings"
)

// headLen is how many bytes are looked at: what http.DetectContentType reads.
const headLen = 512

const (
	binary  = "application/octet-stream"
	text    = "text/plain"
	htmlDoc = "text/html"
	xmlDoc  = "text/xml"
	pdf     = "application/pdf"
)

// answers maps the types the sniffer has a signature for to its answer, where
// the two are spelled differently or one signature covers several types.
var answers = map[string]string{
	"image/png": "image/png", "image/apng": "image/png", "image/x-png": "image/png",
	"image/jpeg": "image/jpeg", "image/jpg": "image/jpeg", "image/pjpeg": "image/jpeg",
	"image/gif": "image/gif", "image/webp": "image/webp",
	"image/bmp": "image/bmp", "image/x-bmp": "image/bmp", "image/x-ms-bmp": "image/bmp",
	"image/x-icon": "image/x-icon", "image/vnd.microsoft.icon": "image/x-icon",
	pdf: pdf, "application/x-pdf": pdf,
	"application/gzip": "application/x-gzip", "application/x-gzip": "application/x-gzip",
	"application/wasm": "application/wasm",
	"application/ogg":  "application/ogg", "audio/ogg": "application/ogg", "video/ogg": "application/ogg", "audio/opus": "application/ogg",
	"video/webm": "video/webm", "audio/webm": "video/webm",
	"video/x-matroska": "video/webm", "audio/x-matroska": "video/webm", "video/matroska": "video/webm", "audio/matroska": "video/webm",
	"font/woff": "font/woff", "application/font-woff": "font/woff", "font/woff2": "font/woff2",

	"audio/mpeg": "audio/mpeg", "audio/mp3": "audio/mpeg", "audio/x-mp3": "audio/mpeg", "audio/x-mpeg": "audio/mpeg",
	"video/mp4": "video/mp4", "audio/mp4": "video/mp4", "audio/m4a": "video/mp4", "audio/x-m4a": "video/mp4", "video/x-m4v": "video/mp4",
	"video/quicktime": "video/mp4", "video/3gpp": "video/mp4", "video/3gpp2": "video/mp4", "audio/3gpp": "video/mp4",
	"audio/wave": "audio/wave", "audio/wav": "audio/wave", "audio/x-wav": "audio/wave", "audio/vnd.wave": "audio/wave",
	"video/avi": "video/avi", "video/x-msvideo": "video/avi", "video/msvideo": "video/avi", "video/vnd.avi": "video/avi",
	"audio/aiff": "audio/aiff", "audio/x-aiff": "audio/aiff",
	"audio/midi": "audio/midi", "audio/x-midi": "audio/midi", "audio/mid": "audio/midi",
}

// always are the answers the sniffer gives for every real file of the type, so
// that "no answer" means the file is something else. MP3, MP4, WAV and the
// like have forms it does not know.
var always = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true, "image/bmp": true, "image/x-icon": true,
	pdf: true, "application/x-gzip": true, "application/wasm": true, "application/ogg": true,
	"video/webm": true, "font/woff": true, "font/woff2": true,
}

// textTypes are the text formats that neither text/ nor a suffix shows.
var textTypes = map[string]bool{
	"application/json": true, "application/x-ndjson": true, "application/xml": true, "application/yaml": true, "application/x-yaml": true,
	"application/toml": true, "application/javascript": true, "application/x-javascript": true, "application/ecmascript": true,
	"application/sql": true, "application/graphql": true, "application/x-sh": true, "application/x-www-form-urlencoded": true,
}

func isXML(t string) bool {
	return t == xmlDoc || t == "application/xml" || strings.HasSuffix(t, "+xml")
}

func isText(t string) bool {
	return strings.HasPrefix(t, "text/") || textTypes[t] || isXML(t) || strings.HasSuffix(t, "+json") || strings.HasSuffix(t, "+yaml")
}

func isMedia(t string) bool {
	top, _, _ := strings.Cut(t, "/")
	return top == "image" || top == "audio" || top == "video" || top == "font"
}

// Agrees reports whether a file that starts with head can be of the declared
// type. head is the first 512 bytes, or all of a shorter file; more is
// ignored. It agrees when the bytes match, when they look like a container or
// a superset of the type (ZIP for DOCX, XML for SVG, plain text for CSV), and
// when they match nothing known although a real file of the type might. A file
// sent as application/octet-stream claims nothing, so it always agrees.
func Agrees(declared string, head []byte) bool {
	d, _, _ := strings.Cut(declared, ";")
	d = strings.ToLower(strings.TrimSpace(d))
	head = head[:min(len(head), headLen)]
	known := answers[d]
	// other is a type the sniffer never names, such as a DOCX or an old XLS.
	other := known == "" && !isText(d) && !isMedia(d)

	got := detect(head)
	// Readers accept a PDF whose header comes late, after a line break or a few
	// stray bytes.
	if known == pdf && (got == binary || got == text) && bytes.Contains(head, []byte("%PDF-")) {
		return true
	}
	switch got {
	case binary:
		return d == binary || (!isText(d) && !always[known])
	case text:
		return isText(d) || other
	case xmlDoc:
		return isXML(d) || d == text || d == htmlDoc || other
	case htmlDoc:
		// Markdown may start with a tag. Any other text type is a claim that
		// the file is not HTML.
		return d == htmlDoc || d == "application/xhtml+xml" || d == "text/markdown" || d == binary
	case "application/zip", "application/x-gzip", "application/x-rar-compressed":
		return d == got || known == got || other
	default:
		return d == got || known == got || d == binary
	}
}

// detect is http.DetectContentType without parameters, corrected where its
// answer would refuse real files or miss HTML.
func detect(head []byte) string {
	// SVG and Markdown files may start with a comment too, so what follows it
	// decides.
	head = skipComments(bytes.TrimPrefix(head, []byte("\xef\xbb\xbf")))
	switch t := mediaType(head); t {
	case "image/bmp", "audio/mpeg", "font/otf":
		// These signatures are plain letters (BM, ID3, OTTO), so a CSV that
		// starts with "BMI" has one. A real file goes on with control bytes.
		if !hasControl(head) {
			return text
		}
		return t
	case "font/ttf":
		return binary // four bytes that other formats share.
	default:
		return t
	}
}

func mediaType(head []byte) string {
	t, _, _ := strings.Cut(http.DetectContentType(head), ";")
	return t
}

// commentEnd is where a browser ends a comment, after its "<!--". Besides "-->"
// that is "--!>", and a ">" or "->" that comes at once.
var commentEnd = regexp.MustCompile(`^-?>|--!?>`)

// skipComments drops leading comments, and white space around them. A comment
// that does not end leaves nothing.
func skipComments(b []byte) []byte {
	for {
		rest, ok := bytes.CutPrefix(bytes.TrimLeft(b, "\t\n\f\r "), []byte("<!--"))
		if !ok {
			return b
		}
		end := commentEnd.FindIndex(rest)
		if end == nil {
			return nil
		}
		b = rest[end[1]:]
	}
}

// hasControl reports a byte that no text file has.
func hasControl(b []byte) bool {
	return bytes.ContainsFunc(b, func(r rune) bool {
		return r < 0x20 && r != '\t' && r != '\n' && r != '\f' && r != '\r' && r != 0x1b
	})
}
