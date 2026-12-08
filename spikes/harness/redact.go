package harness

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const redacted = "[redacted]"

var sensitiveParam = regexp.MustCompile(`(?i)(X-Amz-(?:Signature|Credential|Security-Token)=)[^&\s"'<>]*`)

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
	secrets[s] = struct{}{}
	secrets[url.QueryEscape(s)] = struct{}{}
	secrets[url.PathEscape(s)] = struct{}{}
}

// Redact removes presigned-URL credentials and any registered secret from s.
func Redact(s string) string {
	s = sensitiveParam.ReplaceAllString(s, "${1}"+redacted)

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
