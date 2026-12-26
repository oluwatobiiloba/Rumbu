package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestCatalogueMatchesSpec(t *testing.T) {
	_, doc := loadSpec(t)
	pv, ok := doc.Components.Schemas.Get("Problem")
	if !ok {
		t.Fatal("Problem schema missing")
	}
	p := pv.Schema()
	ext, ok := p.Extensions.Get("x-rumbufs-codes")
	if !ok {
		t.Fatal("x-rumbufs-codes missing")
	}
	var spec map[string]struct {
		Status []int  `yaml:"status"`
		Title  string `yaml:"title"`
	}
	if err := ext.Decode(&spec); err != nil {
		t.Fatalf("decode x-rumbufs-codes: %v", err)
	}
	if len(spec) != 35 || len(catalogue) != 35 {
		t.Fatalf("spec has %d codes, catalogue %d, want 35", len(spec), len(catalogue))
	}
	for c, e := range catalogue {
		s, ok := spec[string(c)]
		if !ok {
			t.Errorf("code %q is in the catalogue but not in the spec", c)
			continue
		}
		if !slices.Contains(s.Status, e.Status) {
			t.Errorf("%s: status %d not in spec %v", c, e.Status, s.Status)
		}
		if s.Title != e.Title {
			t.Errorf("%s: title %q, spec %q", c, e.Title, s.Title)
		}
	}
	for c := range spec {
		if _, ok := catalogue[Code(c)]; !ok {
			t.Errorf("code %q is in the spec but not in the catalogue", c)
		}
	}
}

// problemOnce serves writeProblem through the request-id middleware.
func problemOnce(t *testing.T, c Code, clientID string) (reply, []byte) {
	t.Helper()
	s := newServer(newHarness(t).deps)
	h := s.requestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, c, "detail text")
	}))
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	if clientID != "" {
		r.Header.Set("X-Request-Id", clientID)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return reply{rec.Code, rec.Header()}, rec.Body.Bytes()
}

func TestProblemShape(t *testing.T) {
	var ids []string
	for _, c := range []Code{CodeNotFound, CodeBudgetExhausted, CodeInvalidRequest} {
		resp, body := problemOnce(t, c, "client-chosen")
		checkProblemResponse(t, resp, body)
		dec := json.NewDecoder(bytes.NewReader(body))
		if tok, _ := dec.Token(); tok != json.Delim('{') {
			t.Fatalf("body is not an object: %s", body)
		}
		var members []string
		for dec.More() {
			k, _ := dec.Token()
			members = append(members, k.(string))
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				t.Fatal(err)
			}
		}
		if want := []string{"type", "title", "status", "code", "detail", "request_id"}; !slices.Equal(members, want) {
			t.Errorf("members = %v, want %v", members, want)
		}
		var m struct {
			Type, Title, Code, Detail string
			Status                    int
			RequestID                 string `json:"request_id"`
		}
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatal(err)
		}
		e := catalogue[c]
		if m.Type != "urn:rumbufs:problem:"+string(c) || m.Title != e.Title || m.Status != e.Status || resp.StatusCode != e.Status {
			t.Errorf("%s: got %+v (http %d)", c, m, resp.StatusCode)
		}
		id, err := uuid.Parse(m.RequestID)
		if err != nil || id.Version() != 7 {
			t.Errorf("request_id %q is not a UUIDv7 (%v)", m.RequestID, err)
		}
		if m.RequestID == "client-chosen" {
			t.Error("request_id was taken from the client")
		}
		ids = append(ids, m.RequestID)
	}
	if ids[0] == ids[1] || ids[1] == ids[2] {
		t.Errorf("request ids repeat: %v", ids)
	}
	resp, _ := problemOnce(t, CodeBudgetExhausted, "")
	if resp.Header.Get("Retry-After") != "1" {
		t.Errorf("budget_exhausted Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	resp, _ = problemOnce(t, CodeNotFound, "")
	if resp.Header.Get("Retry-After") != "" {
		t.Errorf("not_found carries Retry-After")
	}
}

func TestUnknownCodeBecomesInternal(t *testing.T) {
	resp, body := problemOnce(t, Code("nope"), "")
	if resp.StatusCode != 500 || !bytes.Contains(body, []byte(`"code":"internal"`)) {
		t.Errorf("got %d %s", resp.StatusCode, body)
	}
}
