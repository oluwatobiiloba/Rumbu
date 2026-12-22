package sniff

import (
	"strings"
	"testing"
)

const (
	pngHead  = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	jpegHead = "\xff\xd8\xff\xe0\x00\x10JFIF\x00"
	pdfHead  = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
	zipHead  = "PK\x03\x04\x14\x00\x06\x00\x08\x00"
	oleHead  = "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x00"
	mp4Head  = "\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
	heicHead = "\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"
	webmHead = "\x1a\x45\xdf\xa3\x01\x00\x00\x00"
	gzHead   = "\x1f\x8b\x08\x00\x00\x00\x00\x00"
	unknown  = "\x00\x01\x02\x03\x04\x05"
	docx     = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)

// TestAgrees is R191: real files pass, and bytes never pass as a type the
// sniffer would have recognised.
func TestAgrees(t *testing.T) {
	long := strings.Repeat("x", 600)
	for _, tc := range []struct {
		name, declared, head string
		want                 bool
	}{
		// The type and the bytes match.
		{"png", "image/png", pngHead, true},
		{"png, upper case and parameter", "Image/PNG; x=1", pngHead, true},
		{"jpeg", "image/jpeg", jpegHead, true},
		{"jpg alias", "image/jpg", jpegHead, true},
		{"gif", "image/gif", "GIF89a\x01\x00", true},
		{"webp", "image/webp", "RIFF\x00\x00\x00\x00WEBPVP8 ", true},
		{"icon alias", "image/vnd.microsoft.icon", "\x00\x00\x01\x00\x01\x00", true},
		{"bmp", "image/bmp", "BM\x36\x00\x00\x00\x00\x00", true},
		{"pdf", "application/pdf", pdfHead, true},
		{"pdf after junk", "application/pdf", "\r\n\x00junk" + pdfHead, true},
		{"pdf after a line break", "application/pdf", "\r\n%PDF-1.4\n1 0 obj", true},
		{"text about pdf", "text/plain", "a header is %PDF-1.7", true},
		{"gzip alias", "application/gzip", gzHead, true},
		{"mp4", "video/mp4", mp4Head, true},
		{"m4a in an mp4 box", "audio/x-m4a", mp4Head, true},
		{"quicktime in an mp4 box", "video/quicktime", mp4Head, true},
		{"webm", "video/webm", webmHead, true},
		{"webm audio", "audio/webm", webmHead, true},
		{"matroska", "video/x-matroska", webmHead, true},
		{"mp3 with a tag", "audio/mpeg", "ID3\x03\x00\x00\x00", true},
		{"mp3 without a tag", "audio/mpeg", "\xff\xfb\x90\x00\x00", true},
		{"wav", "audio/wav", "RIFF\x00\x00\x00\x00WAVE", true},
		{"html", "text/html", "<!DOCTYPE html><html>", true},

		// The sniffed type is a container or a superset.
		{"docx", docx, zipHead, true},
		{"odt", "application/vnd.oasis.opendocument.text", zipHead, true},
		{"epub", "application/epub+zip", zipHead, true},
		{"zip as windows names it", "application/x-zip-compressed", zipHead, true},
		{"docx named .doc", "application/msword", zipHead, true},
		{"tgz", "application/x-compressed-tar", gzHead, true},
		{"svg with a declaration", "image/svg+xml", `<?xml version="1.0"?><svg>`, true},
		{"svg without one", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg">`, true},
		{"svg after a comment", "image/svg+xml", "<!-- made by hand -->\n<svg>", true},
		{"svg after a long comment", "image/svg+xml", "<!-- " + long, true},
		{"gpx", "application/gpx+xml", `<?xml version="1.0"?><gpx>`, true},
		{"xhtml sent as html", "text/html", `<?xml version="1.0"?><!DOCTYPE html>`, true},
		{"xml in a text file", "text/plain", `<?xml version="1.0"?>`, true},
		{"text with no signature", "text/plain", "hello", true},
		{"csv", "text/csv", "a,b\n1,2\n", true},
		{"csv starting BM", "text/csv", "BMI,weight\n21,60\n", true},
		{"text starting OTTO", "text/plain", "OTTO and others", true},
		{"text starting ID3", "text/plain", "ID3 tags explained", true},
		{"csv as windows names it", "application/vnd.ms-excel", "a,b\n1,2\n", true},
		{"json", "application/json", `{"a":1}`, true},
		{"json suffix", "application/fhir+json", `{"a":1}`, true},
		{"utf-16 text", "text/plain", "\xff\xfeh\x00i\x00", true},
		{"utf-8 text with a mark", "text/plain", "\xef\xbb\xbfhello", true},
		{"mail", "message/rfc822", "From: a@example.com\r\n", true},
		{"markdown starting with html", "text/markdown", "<h1 align=center>Title</h1>", true},

		// The sniffer has no answer.
		{"heic", "image/heic", heicHead, true},
		{"old word", "application/msword", oleHead, true},
		{"encrypted docx", docx, oleHead, true},
		{"unknown type", "application/x-something", unknown, true},

		// No claim at all.
		{"octet-stream over text", "application/octet-stream", "hello", true},
		{"octet-stream over html", "application/octet-stream", "<html>", true},
		{"octet-stream over nothing", "application/octet-stream", "", true},

		// Empty files.
		{"empty text", "text/plain", "", true},
		{"empty docx", docx, "", true},
		{"empty png", "image/png", "", false},
		{"empty pdf", "application/pdf", "", false},

		// Disguises.
		{"html as png", "image/png", "<html><script>", false},
		{"html as jpeg after spaces", "image/jpeg", "\n\t <script>", false},
		{"html as heic", "image/heic", "<html>", false},
		{"html as svg", "image/svg+xml", "<html><script>", false},
		{"html after a comment as svg", "image/svg+xml", "<!-- x --><html><script>", false},
		{"html as pdf", "application/pdf", "<html>", false},
		{"html holding a pdf header", "application/pdf", "<html>%PDF-1.7", false},
		{"zip holding a pdf header", "application/pdf", zipHead + "%PDF-1.7", false},
		{"html as docx", docx, "<html>", false},
		{"html as text", "text/plain", "<html>", false},
		{"html as text after a byte order mark", "text/plain", "\xef\xbb\xbf<html>", false},
		{"html as text after a comment", "text/plain", "<!-- x --> <script>", false},
		{"html after an empty comment", "text/plain", "<!--><script>", false},
		{"html after another empty comment", "text/plain", "<!---><script>", false},
		{"html after a comment without spaces", "text/plain", "<!--x--><script>", false},
		{"html after a comment a browser ends", "text/plain", "<!-- x --!><script>", false},
		{"html as json", "application/json", "<html>", false},
		{"xml as png", "image/png", `<?xml version="1.0"?>`, false},
		{"xml as json", "application/json", `<?xml version="1.0"?>`, false},
		{"script as heic", "image/heic", "alert(1)", false},
		{"script as png", "image/png", "alert(1)", false},
		{"text as mp4", "video/mp4", "hello", false},
		{"text as mp3", "audio/mpeg", "hello", false},
		{"unknown bytes as png", "image/png", unknown, false},
		{"unknown bytes as pdf", "application/pdf", unknown, false},
		{"unknown bytes as text", "text/plain", unknown, false},
		{"unknown bytes as json", "application/json", unknown, false},
		{"png as jpeg", "image/jpeg", pngHead, false},
		{"png as pdf", "application/pdf", pngHead, false},
		{"png as docx", docx, pngHead, false},
		{"zip as png", "image/png", zipHead, false},
		{"zip as heic", "image/heic", zipHead, false},
		{"zip as pdf", "application/pdf", zipHead, false},
		{"zip as gzip", "application/gzip", zipHead, false},
		{"zip as text", "text/plain", zipHead, false},
		{"zip as json", "application/json", zipHead, false},
		{"pdf as png", "image/png", pdfHead, false},
		{"truncated png", "image/png", "\x89PNG", false},
		{"text saying it is a pdf later", "image/png", "see %PDF-", false},
	} {
		if got := Agrees(tc.declared, []byte(tc.head)); got != tc.want {
			t.Errorf("%s: Agrees(%q) = %v, want %v", tc.name, tc.declared, got, tc.want)
		}
	}
}

// TestAgreesReadsOnlyTheHead: bytes past the first 512 decide nothing.
func TestAgreesReadsOnlyTheHead(t *testing.T) {
	text := strings.Repeat("a", headLen)
	if !Agrees("text/plain", []byte(text+"\x00\x01")) {
		t.Error("a byte past the head was read")
	}
	if Agrees("text/plain", []byte(text[1:]+"\x00")) {
		t.Error("the last byte of the head was not read")
	}
}
