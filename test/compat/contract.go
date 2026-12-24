//go:build compat

package compat

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	"github.com/pb33f/libopenapi-validator/config"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"
)

// specFile is the OpenAPI contract every HTTP response is checked against.
const specFile = "../../api/openapi.yaml"

var (
	specOnce sync.Once
	specVal  validator.Validator
	specDoc  *v3.Document
	specErr  error
)

func loadSpec(t *testing.T) (validator.Validator, *v3.Document) {
	t.Helper()
	specOnce.Do(func() {
		raw, err := os.ReadFile(specFile)
		if err != nil {
			specErr = err
			return
		}
		doc, err := libopenapi.NewDocument(raw)
		if err != nil {
			specErr = err
			return
		}
		m, err := doc.BuildV3Model()
		if err != nil {
			specErr = err
			return
		}
		specDoc = &m.Model
		v, errs := validator.NewValidator(doc, config.WithFormatAssertions())
		if len(errs) > 0 {
			specErr = errs[0]
			return
		}
		specVal = v
	})
	if specErr != nil {
		t.Fatalf("libopenapi-validator cannot load the contract: %v", specErr)
	}
	return specVal, specDoc
}

var keyPaths = []*regexp.Regexp{
	regexp.MustCompile(`^(/v1/stores/[^/]+/objects/).+$`),
	regexp.MustCompile(`^(/v1/stores/[^/]+/access/).+$`),
	regexp.MustCompile(`^(/p/[^/]+/).+$`),
	regexp.MustCompile(`^(/v1/d/).+$`),    // keeps a token out of a failure message
	regexp.MustCompile(`^(/v1/u/)[^/]+$`), // the same
}

// uploadStep is a step of a direct upload: the token is not the last segment.
var uploadStep = regexp.MustCompile(`^(/v1/u/)[^/]+(/[a-z]+)$`)

// rewriteKeyPath replaces the greedy key part of a path with one segment, as
// the schema cannot express the key grammar.
func rewriteKeyPath(p string) string {
	if m := uploadStep.FindStringSubmatch(p); m != nil {
		return m[1] + "k" + m[2]
	}
	for _, re := range keyPaths {
		if m := re.FindStringSubmatch(p); m != nil {
			return m[1] + "k"
		}
	}
	return p
}

func templateRegexp(tpl string) *regexp.Regexp {
	parts := strings.Split(tpl, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "{") {
			parts[i] = "[^/]+"
		} else {
			parts[i] = regexp.QuoteMeta(p)
		}
	}
	return regexp.MustCompile("^" + strings.Join(parts, "/") + "$")
}

func specOperation(t *testing.T, method, path string) *v3.Operation {
	t.Helper()
	_, doc := loadSpec(t)
	for tpl, item := range doc.Paths.PathItems.FromOldest() {
		if !templateRegexp(tpl).MatchString(path) {
			continue
		}
		if o, ok := item.GetOperations().Get(strings.ToLower(method)); ok {
			return o
		}
	}
	return nil
}

// checkContract validates a response against the OpenAPI contract. path is
// the decoded request path; its key part is rewritten to one segment first.
// HEAD checks only that the status is declared. Problem responses also get
// the ADR 0017 header and member checks. It reports with t.Errorf and never
// prints the path or the body: they can hold a key.
func checkContract(t *testing.T, method, path string, resp *http.Response, body []byte) {
	t.Helper()
	v, _ := loadSpec(t)
	p := rewriteKeyPath(path)
	op := specOperation(t, method, p)
	if op == nil {
		t.Errorf("contract: no operation for %s %s", method, rewriteKeyPath(p))
		return
	}
	if method == http.MethodHead {
		code := strconv.Itoa(resp.StatusCode)
		if _, ok := op.Responses.Codes.Get(code); !ok && op.Responses.Default == nil {
			t.Errorf("contract: HEAD %s: status %s is not declared", p, code)
		}
	} else {
		cr := &http.Request{
			Method: method, Host: "127.0.0.1:8080", Header: http.Header{},
			URL: &url.URL{Scheme: "http", Host: "127.0.0.1:8080", Path: p},
		}
		r2 := *resp
		r2.Body = io.NopCloser(bytes.NewReader(body))
		if ok, errs := v.ValidateHttpResponse(cr, &r2); !ok {
			for _, e := range errs {
				// Reasons can repeat values of the body. The place is enough.
				var at []string
				for _, s := range e.SchemaValidationErrors {
					at = append(at, s.FieldPath)
				}
				t.Errorf("contract: %s %s -> %d: %s %v", method, p, resp.StatusCode, e.Message, at)
			}
		}
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") {
		checkProblemResponse(t, resp, body)
	}
}

// checkProblemResponse asserts the ADR 0017 section 2 wire rules.
func checkProblemResponse(t *testing.T, resp *http.Response, body []byte) {
	t.Helper()
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("problem Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("problem Cache-Control = %q, want no-store", cc)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Errorf("problem body is not JSON")
		return
	}
	if _, has := m["instance"]; has {
		t.Error("problem carries instance")
	}
	_, hasRetry := resp.Header["Retry-After"]
	// backend_unavailable carries Retry-After only when the store throttled.
	if want := m["code"] == "budget_exhausted"; hasRetry != want && (!hasRetry || m["code"] != "backend_unavailable") {
		t.Errorf("Retry-After present = %v, want %v for code %v", hasRetry, want, m["code"])
	}
	if hasRetry && resp.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q, want 1", resp.Header.Get("Retry-After"))
	}
}
