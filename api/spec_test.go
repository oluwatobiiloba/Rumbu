package api_test

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pb33f/libopenapi"
	"github.com/pb33f/libopenapi/datamodel/high/base"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"
)

const (
	specPath     = "openapi.yaml"
	adr0017Path  = "../docs/decisions/0017-state-rule-and-errors.md"
	problemMedia = "application/problem+json"
	problemRef   = "#/components/schemas/Problem"
	publicOpID   = "getPublicObject"
)

// operationalIDs are the four operator routes. They have no error path in
// ADR 0017's catalogue (they never authenticate and never call a backend), so
// they are exempt from the problem-response rule.
var operationalIDs = map[string]bool{"getHealth": true, "getReady": true, "getVersion": true, "getMetrics": true}

var knownScopes = []string{"access:write", "objects:delete", "objects:read", "objects:write"}

type op struct {
	id, method, path string
	o                *v3.Operation
}

func loadModel(t *testing.T) *v3.Document {
	t.Helper()
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	doc, err := libopenapi.NewDocument(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}
	m, err := doc.BuildV3Model()
	if err != nil {
		t.Fatalf("build v3 model: %v", err)
	}
	return &m.Model
}

func operations(t *testing.T, d *v3.Document) []op {
	t.Helper()
	var out []op
	for path, item := range d.Paths.PathItems.FromOldest() {
		for method, o := range item.GetOperations().FromOldest() {
			out = append(out, op{id: o.OperationId, method: strings.ToUpper(method), path: path, o: o})
		}
	}
	return out
}

// catalogue parses the table in ADR 0017 section 3: code -> statuses and title.
type entry struct {
	statuses []int
	title    string
}

func catalogue(t *testing.T) map[string]entry {
	t.Helper()
	raw, err := os.ReadFile(adr0017Path)
	if err != nil {
		t.Fatalf("read ADR 0017: %v", err)
	}
	text := string(raw)
	start := strings.Index(text, "### 3. The v0.1 code catalogue")
	end := strings.Index(text, "### 4. The public route")
	if start < 0 || end < start {
		t.Fatal("ADR 0017 section 3 or 4 heading not found")
	}
	row := regexp.MustCompile("^\\| `([a-z_]+)` \\| ([^|]+) \\| ([^|]+) \\|")
	num := regexp.MustCompile(`\d{3}`)
	cat := map[string]entry{}
	for line := range strings.SplitSeq(text[start:end], "\n") {
		m := row.FindStringSubmatch(line)
		if m == nil || m[1] == "code" { // no match, or the header row
			continue
		}
		var st []int
		for _, s := range num.FindAllString(m[2], -1) {
			n, _ := strconv.Atoi(s)
			st = append(st, n)
		}
		cat[m[1]] = entry{statuses: st, title: strings.TrimSpace(m[3])}
	}
	if len(cat) == 0 {
		t.Fatalf("parsed %d catalogue rows from ADR 0017 section 3", len(cat))
	}
	return cat
}

func problemSchema(t *testing.T, d *v3.Document) *base.Schema {
	t.Helper()
	p, ok := d.Components.Schemas.Get("Problem")
	if !ok {
		t.Fatal("components.schemas.Problem missing")
	}
	return p.Schema()
}

func TestSpecIsValidOpenAPI31(t *testing.T) {
	d := loadModel(t)
	if !strings.HasPrefix(d.Version, "3.1") {
		t.Fatalf("openapi version = %q, want 3.1.x", d.Version)
	}
	ops := operations(t, d)
	if len(ops) == 0 {
		t.Fatal("no operations")
	}
	seen := map[string]bool{}
	for _, o := range ops {
		if o.id == "" {
			t.Errorf("%s %s has no operationId", o.method, o.path)
		}
		if seen[o.id] {
			t.Errorf("duplicate operationId %q", o.id)
		}
		seen[o.id] = true
	}
}

func TestEveryOperationHasProblemResponses(t *testing.T) {
	d := loadModel(t)
	for _, o := range operations(t, d) {
		if o.id == publicOpID || operationalIDs[o.id] {
			continue
		}
		found := false
		check := func(label string, r *v3.Response) {
			if r == nil || r.Content == nil {
				return
			}
			mt, ok := r.Content.Get(problemMedia)
			if !ok || mt.Schema == nil {
				return
			}
			if mt.Schema.GetReference() == problemRef {
				found = true
			} else {
				t.Errorf("%s (%s): %s schema is %q, want %s", o.id, o.path, label, mt.Schema.GetReference(), problemRef)
			}
		}
		for code, r := range o.o.Responses.Codes.FromOldest() {
			if strings.HasPrefix(code, "4") {
				check(code, r)
			}
		}
		check("default", o.o.Responses.Default)
		if !found {
			t.Errorf("%s %s (%s) has no default or 4xx %s response referencing %s", o.method, o.path, o.id, problemMedia, problemRef)
		}
	}
}

func TestErrorCodesMatchCatalogue(t *testing.T) {
	d := loadModel(t)
	cat := catalogue(t)
	p := problemSchema(t, d)

	codeProp, ok := p.Properties.Get("code")
	if !ok {
		t.Fatal("Problem.code missing")
	}
	got := map[string]bool{}
	for _, n := range codeProp.Schema().Enum {
		got[n.Value] = true
	}
	for c := range cat {
		if !got[c] {
			t.Errorf("code %q is in ADR 0017 section 3 but not in the Problem.code enum", c)
		}
	}
	for c := range got {
		if _, ok := cat[c]; !ok {
			t.Errorf("code %q is in the Problem.code enum but not in ADR 0017 section 3", c)
		}
	}

	// x-rumbufs-codes carries each code's status list and title so the table can be checked.
	ext, ok := p.Extensions.Get("x-rumbufs-codes")
	if !ok {
		t.Fatal("Problem is missing x-rumbufs-codes")
	}
	var specCodes map[string]struct {
		Status []int  `yaml:"status"`
		Title  string `yaml:"title"`
	}
	if err := ext.Decode(&specCodes); err != nil {
		t.Fatalf("decode x-rumbufs-codes: %v", err)
	}
	for c, e := range cat {
		s, ok := specCodes[c]
		if !ok {
			t.Errorf("x-rumbufs-codes lacks %q", c)
			continue
		}
		a, b := slices.Clone(s.Status), slices.Clone(e.statuses)
		sort.Ints(a)
		sort.Ints(b)
		if !slices.Equal(a, b) {
			t.Errorf("code %q: spec status %v, ADR 0017 %v", c, a, b)
		}
		if s.Title != e.title {
			t.Errorf("code %q: spec title %q, ADR 0017 %q", c, s.Title, e.title)
		}
	}
	for c := range specCodes {
		if _, ok := cat[c]; !ok {
			t.Errorf("x-rumbufs-codes has %q, which is not in ADR 0017", c)
		}
	}
}

func TestProblemSchemaFieldsMatchADR(t *testing.T) {
	d := loadModel(t)
	p := problemSchema(t, d)
	want := []string{"type", "title", "status", "code", "detail", "request_id"}
	var have []string
	for k := range p.Properties.KeysFromOldest() {
		have = append(have, k)
	}
	sort.Strings(want)
	sort.Strings(have)
	if !slices.Equal(want, have) {
		t.Errorf("Problem properties = %v, want %v (ADR 0017 section 2; no instance)", have, want)
	}
	// The schema stays open on purpose: clients ignore unknown members so later releases can add optional ones.
	req := slices.Clone(p.Required)
	sort.Strings(req)
	if want := []string{"code", "request_id", "status", "title", "type"}; !slices.Equal(req, want) {
		t.Errorf("Problem.required = %v, want %v (detail is optional)", req, want)
	}
}

// Every error status an operation declares must be a status in the catalogue.
func TestDeclaredErrorStatusesAreInCatalogue(t *testing.T) {
	d := loadModel(t)
	allowed := map[int]bool{}
	for _, e := range catalogue(t) {
		for _, s := range e.statuses {
			allowed[s] = true
		}
	}
	// 412 and 416 on the public route are empty-bodied, not problems; the catalogue has them anyway.
	for _, o := range operations(t, d) {
		for code := range o.o.Responses.Codes.KeysFromOldest() {
			n, err := strconv.Atoi(code)
			if err != nil || n < 400 {
				continue
			}
			if !allowed[n] {
				t.Errorf("%s declares %d, which no ADR 0017 code uses", o.id, n)
			}
		}
	}
}

func TestPublicRouteDeclaresOnlyAllowedResponses(t *testing.T) {
	d := loadModel(t)
	var pub *op
	for _, o := range operations(t, d) {
		if o.id == publicOpID {
			pub = &o
		}
	}
	if pub == nil {
		t.Fatalf("operation %s missing", publicOpID)
	}
	if pub.path != "/p/{store}/{key}" || pub.method != "GET" {
		t.Errorf("public route is %s %s, want GET /p/{store}/{key} (ADR 0007)", pub.method, pub.path)
	}
	if pub.o.Responses.Default != nil {
		t.Error("public route must not declare a default response (ADR 0017 section 4)")
	}
	var got []string
	for c := range pub.o.Responses.Codes.KeysFromOldest() {
		got = append(got, c)
	}
	sort.Strings(got)
	want := []string{"200", "206", "302", "304", "404", "412", "416", "429", "503"} // 302: ADR 0018.
	if !slices.Equal(got, want) {
		t.Errorf("public route responses = %v, want exactly %v", got, want)
	}
	if len(pub.o.Security) != 0 || pub.o.GoLow().Security.KeyNode == nil {
		t.Error("public route must declare security: []")
	}

	fixed := adrPublicBodies(t)
	for _, code := range []string{"404", "429", "503"} {
		r := pub.o.Responses.FindResponseByCode(mustAtoi(code))
		if r == nil || r.Content == nil {
			t.Fatalf("public %s response or its content is missing", code)
		}
		mt, ok := r.Content.Get(problemMedia)
		if !ok || mt.Schema == nil {
			t.Fatalf("public %s lacks %s content", code, problemMedia)
		}
		if ref := mt.Schema.GetReference(); ref != "#/components/schemas/PublicProblem" {
			t.Errorf("public %s schema = %q, want #/components/schemas/PublicProblem", code, ref)
		}
		if mt.Example == nil {
			t.Errorf("public %s has no example", code)
			continue
		}
		var got any
		if err := mt.Example.Decode(&got); err != nil {
			t.Errorf("public %s example: %v", code, err)
			continue
		}
		gotJSON, _ := json.Marshal(got)
		if !jsonEqual(t, gotJSON, fixed[code]) {
			t.Errorf("public %s example = %s, want ADR 0017 section 4 body %s", code, gotJSON, fixed[code])
		}
		if _, ok := r.Headers.Get("Cache-Control"); !ok {
			t.Errorf("public %s lacks Cache-Control: no-store", code)
		}
	}
	ps, ok := d.Components.Schemas.Get("PublicProblem")
	if !ok {
		t.Fatal("components.schemas.PublicProblem missing")
	}
	var fields []string
	for k := range ps.Schema().Properties.KeysFromOldest() {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	if !slices.Equal(fields, []string{"code", "status", "title", "type"}) {
		t.Errorf("PublicProblem properties = %v, want [code status title type]", fields)
	}
}

// adrPublicBodies returns the three JSON blocks of ADR 0017 section 4, keyed by status code.
func adrPublicBodies(t *testing.T) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile(adr0017Path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	sec := text[strings.Index(text, "### 4. The public route"):]
	blocks := regexp.MustCompile("(?s)```json\n(.*?)\n```").FindAllStringSubmatch(sec, -1)
	if len(blocks) != 3 {
		t.Fatalf("found %d JSON blocks in ADR 0017 section 4, want 3", len(blocks))
	}
	out := map[string][]byte{}
	for _, b := range blocks {
		var v struct {
			Status int `json:"status"`
		}
		if err := json.Unmarshal([]byte(b[1]), &v); err != nil {
			t.Fatal(err)
		}
		out[strconv.Itoa(v.Status)] = []byte(b[1])
	}
	return out
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return string(ax) == string(by)
}

func mustAtoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}

func TestEverySecuredOperationDeclaresKnownScopes(t *testing.T) {
	d := loadModel(t)
	if _, ok := d.Components.SecuritySchemes.Get("apiKey"); !ok {
		t.Fatal("security scheme apiKey missing")
	}
	for _, o := range operations(t, d) {
		if o.o.GoLow().Security.KeyNode == nil {
			t.Errorf("%s declares no security (use security: [] for public routes)", o.id)
			continue
		}
		got := authOf(o.o)
		if want, ok := expected[o.id]; ok && got != want.auth {
			t.Errorf("%s auth = %q, want %q", o.id, got, want.auth)
		}
		for _, req := range o.o.Security {
			for name, scopes := range req.Requirements.FromOldest() {
				if name != "apiKey" {
					t.Errorf("%s uses unknown scheme %q", o.id, name)
				}
				for _, s := range scopes {
					if !slices.Contains(knownScopes, s) {
						t.Errorf("%s uses unknown scope %q", o.id, s)
					}
				}
			}
		}
	}
}

// authOf renders an operation's security the way README.md does: "none", or "apiKey: a + b".
// Token-authenticated operations are security: [] too; README marks them "token" by path.
func authOf(o *v3.Operation) string {
	if len(o.Security) == 0 {
		return "none"
	}
	var scopes []string
	for _, req := range o.Security {
		for _, sc := range req.Requirements.FromOldest() {
			scopes = append(scopes, sc...)
		}
	}
	return "apiKey: " + strings.Join(scopes, " + ")
}

type expect struct{ sig, auth string }

var expected = map[string]expect{
	"putObject":            {"PUT /v1/stores/{store}/objects/{key}", "apiKey: objects:write"},
	"getObject":            {"GET /v1/stores/{store}/objects/{key}", "apiKey: objects:read"},
	"headObject":           {"HEAD /v1/stores/{store}/objects/{key}", "apiKey: objects:read"},
	"deleteObject":         {"DELETE /v1/stores/{store}/objects/{key}", "apiKey: objects:delete"},
	"patchObjectMetadata":  {"PATCH /v1/stores/{store}/objects/{key}", "apiKey: objects:write"},
	"listObjects":          {"GET /v1/stores/{store}/objects", "apiKey: objects:read"},
	"createObject":         {"POST /v1/stores/{store}/objects", "apiKey: objects:write"},
	"copyObject":           {"POST /v1/stores/{store}/copy", "apiKey: objects:read + objects:write"},
	"moveObject":           {"POST /v1/stores/{store}/move", "apiKey: objects:read + objects:write + objects:delete"},
	"batchDeleteObjects":   {"POST /v1/stores/{store}/batch-delete", "apiKey: objects:delete"},
	"getObjectAccess":      {"GET /v1/stores/{store}/access/{key}", "apiKey: objects:read"},
	"patchObjectAccess":    {"PATCH /v1/stores/{store}/access/{key}", "apiKey: access:write"},
	"presignPut":           {"POST /v1/stores/{store}/presign/put", "apiKey: objects:write"},
	"presignGet":           {"POST /v1/stores/{store}/presign/get", "apiKey: objects:read"},
	"createMultipart":      {"POST /v1/stores/{store}/multipart", "apiKey: objects:write"},
	"mintUploadToken":      {"POST /v1/stores/{store}/upload-tokens", "apiKey: objects:write"},
	"mintDownloadUrl":      {"POST /v1/stores/{store}/download-urls", "apiKey: objects:read"},
	"getMultipartPartUrls": {"POST /v1/u/{token}/parts", "none"},
	"completeUpload":       {"POST /v1/u/{token}/complete", "none"},
	"abortMultipart":       {"DELETE /v1/u/{token}", "none"},
	"intakeUpload":         {"POST /v1/u/{token}", "none"},
	"getSignedDownload":    {"GET /v1/d/{token}", "none"},
	"getPublicObject":      {"GET /p/{store}/{key}", "none"},
	"getHealth":            {"GET /health", "none"},
	"getReady":             {"GET /ready", "none"},
	"getVersion":           {"GET /version", "none"},
	"getMetrics":           {"GET /metrics", "none"},
}

func TestOperationSetMatchesADRPaths(t *testing.T) {
	d := loadModel(t)
	got := map[string]string{}
	for _, o := range operations(t, d) {
		got[o.id] = o.method + " " + o.path
	}
	for id, w := range expected {
		if got[id] != w.sig {
			t.Errorf("operation %s = %q, want %q", id, got[id], w.sig)
		}
	}
	for id := range got {
		if _, ok := expected[id]; !ok {
			t.Errorf("unexpected operation %s (%s): add it to the expected table and to api/README.md", id, got[id])
		}
	}
	for path := range d.Paths.PathItems.KeysFromOldest() {
		if strings.Contains(path, "?") {
			t.Errorf("path %q contains a query string; ?key= is not part of v1 (ADR 0007)", path)
		}
	}
}

// The four operator routes are the only operations without a problem response. The set is pinned here, so adding
// an exempt operation means editing this test, and each one must really declare no 4xx and no problem body.
func TestOperationalExemptionIsPinned(t *testing.T) {
	d := loadModel(t)
	pinned := []string{"getHealth", "getMetrics", "getReady", "getVersion"}
	var have []string
	for id := range operationalIDs {
		have = append(have, id)
	}
	sort.Strings(have)
	if !slices.Equal(have, pinned) {
		t.Fatalf("exempt operations = %v, want %v", have, pinned)
	}
	for _, o := range operations(t, d) {
		if !operationalIDs[o.id] {
			continue
		}
		if o.o.Responses.Default != nil {
			t.Errorf("%s declares default", o.id)
		}
		for code, r := range o.o.Responses.Codes.FromOldest() {
			if strings.HasPrefix(code, "4") {
				t.Errorf("%s declares %s; an operation with a 4xx must not be exempt", o.id, code)
			}
			if r.Content != nil {
				if _, ok := r.Content.Get(problemMedia); ok {
					t.Errorf("%s %s has a problem body", o.id, code)
				}
			}
		}
	}
}

// R34: visibility and class travel as headers on PUT and generated-key POST, never in the query. R33 and I1.
func TestRequestHeadersAndIdempotency(t *testing.T) {
	d := loadModel(t)
	idem := map[string]bool{"createObject": true, "copyObject": true, "moveObject": true, "batchDeleteObjects": true,
		"presignPut": true, "presignGet": true, "createMultipart": true, "mintUploadToken": true, "mintDownloadUrl": true}
	for _, o := range operations(t, d) {
		names := map[string]string{}
		for _, p := range o.o.Parameters {
			names[p.Name] = p.In
		}
		if (o.id == "putObject" || o.id == "createObject") && (names["Rumbufs-Visibility"] != "header" || names["Rumbufs-Classification"] != "header") {
			t.Errorf("%s must take Rumbufs-Visibility and Rumbufs-Classification headers (R34)", o.id)
		}
		if names["visibility"] == "query" && o.id != "listObjects" || names["classification"] == "query" {
			t.Errorf("%s takes visibility or classification in the query (R34)", o.id)
		}
		if idem[o.id] != (names["Idempotency-Key"] == "header") {
			t.Errorf("%s: Idempotency-Key header = %v, want %v", o.id, names["Idempotency-Key"] == "header", idem[o.id])
		}
	}
}

// Every code BatchDeleteResult can name must exist in the catalogue.
func TestBatchDeleteCodesAreInCatalogue(t *testing.T) {
	d := loadModel(t)
	cat := catalogue(t)
	s, ok := d.Components.Schemas.Get("ProblemCode")
	if !ok {
		t.Fatal("ProblemCode schema missing")
	}
	for _, n := range s.Schema().Enum {
		if _, ok := cat[n.Value]; !ok {
			t.Errorf("ProblemCode %q is not in ADR 0017", n.Value)
		}
	}
}

// api/README.md's operations table is the owner's review artefact; it must match the spec.
func TestReadmeTableMatchesSpec(t *testing.T) {
	d := loadModel(t)
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("^\\| `([A-Za-z]+)` \\| ([A-Z]+) \\| `([^`]+)` \\| ([^|]+) \\| ([^|]*) \\| ([^|]*) \\|$")
	readme := map[string][]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if m := row.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			readme[m[1]] = m[2:]
		}
	}
	set := func(s string) []string {
		var out []string
		for _, f := range strings.Split(s, ",") {
			if f = strings.TrimSpace(f); f != "" && f != "-" {
				out = append(out, f)
			}
		}
		sort.Strings(out)
		return out
	}
	for _, o := range operations(t, d) {
		r, ok := readme[o.id]
		if !ok {
			t.Errorf("README table has no row for %s", o.id)
			continue
		}
		delete(readme, o.id)
		auth := authOf(o.o)
		if auth == "none" && (strings.HasPrefix(o.path, "/v1/u/") || strings.HasPrefix(o.path, "/v1/d/")) {
			auth = "token"
		}
		var ok2, er []string
		for code := range o.o.Responses.Codes.KeysFromOldest() {
			if code[0] == '2' || code[0] == '3' {
				ok2 = append(ok2, code)
			} else {
				er = append(er, code)
			}
		}
		sort.Strings(ok2)
		sort.Strings(er)
		switch {
		case r[0] != o.method || r[1] != o.path:
			t.Errorf("README %s = %s %s, spec %s %s", o.id, r[0], r[1], o.method, o.path)
		case strings.TrimSpace(r[2]) != auth:
			t.Errorf("README %s auth = %q, spec %q", o.id, strings.TrimSpace(r[2]), auth)
		case !slices.Equal(set(r[3]), ok2):
			t.Errorf("README %s success codes = %v, spec %v", o.id, set(r[3]), ok2)
		case !slices.Equal(set(r[4]), er):
			t.Errorf("README %s error codes = %v, spec %v", o.id, set(r[4]), er)
		}
	}
	for id := range readme {
		t.Errorf("README table row %s has no operation in the spec", id)
	}
}
