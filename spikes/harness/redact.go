package harness

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const redacted = "[redacted]"

// Query params and Authorization header fields (SigV4, V2, GCS).
var sensitiveParam = regexp.MustCompile(
	`(?i)((?:X-Amz-|X-Goog-)?(?:Signature|Credential|Security-Token)=|AWSAccessKeyId=)[^&\s"'<>,]*`)

// XML error-body elements that echo signatures, keys or signed material.
const xmlNames = `SignatureProvided|StringToSign|StringToSignBytes|CanonicalRequest|CanonicalRequestBytes|AWSAccessKeyId`

var sensitiveXML = regexp.MustCompile(`(?is)(<(?:` + xmlNames + `)>)(.*?)(</(?:` + xmlNames + `)>)`)

// V2 Authorization header: "AWS <key>:<sig>".
var v2Auth = regexp.MustCompile(`(?i)(\bAWS )[^\s:]+:[^\s,"'<>]+`)

var pctHex = regexp.MustCompile(`%[0-9A-F]{2}`)

func lowerPct(s string) string {
	return pctHex.ReplaceAllStringFunc(s, strings.ToLower)
}

func variants(s string) []string {
	out := []string{s}
	for _, v := range []string{url.QueryEscape(s), url.PathEscape(s)} {
		out = append(out, v, lowerPct(v))
	}
	for _, esc := range []bool{true, false} {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(esc)
		if enc.Encode(s) != nil {
			continue
		}
		j := strings.TrimSuffix(buf.String(), "\n")
		if len(j) < 2 {
			continue
		}
		j = j[1 : len(j)-1]
		// Other encoders also escape the slash.
		out = append(out, j, strings.ReplaceAll(j, "/", `\/`))
	}
	return out
}

var (
	secretsMu sync.Mutex
	secrets   = map[string]struct{}{}
)

// RegisterSecret makes Redact strip s (and its URL-escaped forms) from all output.
func RegisterSecret(s string) {
	if s == "" {
		return
	}
	secretsMu.Lock()
	defer secretsMu.Unlock()
	for _, v := range variants(s) {
		secrets[v] = struct{}{}
	}
}

// Redact removes presigned-URL credentials and any registered secret from s.
func Redact(s string) string {
	s = sensitiveXML.ReplaceAllString(s, "${1}"+redacted+"${3}")
	s = sensitiveParam.ReplaceAllString(s, "${1}"+redacted)
	s = v2Auth.ReplaceAllString(s, "${1}"+redacted)

	secretsMu.Lock()
	list := make([]string, 0, len(secrets))
	for v := range secrets {
		list = append(list, v)
	}
	secretsMu.Unlock()

	// Longest first so a secret containing another is replaced whole.
	sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	for _, v := range list {
		s = strings.ReplaceAll(s, v, redacted)
	}
	return s
}
