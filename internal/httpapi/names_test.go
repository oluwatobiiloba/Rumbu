package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/token"
)

// TestEveryRouteRefusesOtherNames reads the contract, not a list: a route added
// later fails here until it says how it names a file. On a store that reads
// "kyc//m" as "kyc/m", every route refuses that spelling before any backend
// call, so no rule and no prefix is asked about a name that is not the file's
// (ADR 0008). On a store that keeps the names apart, none does.
func TestEveryRouteRefusesOtherNames(t *testing.T) {
	_, doc := loadSpec(t)
	noFile := map[string]bool{"getHealth": true, "getReady": true, "getVersion": true, "getMetrics": true}
	// The JSON bodies that name a file, with NAME for it.
	named := map[string][]string{
		"copyObject":         {`{"source_key":"NAME","destination_key":"x"}`, `{"source_key":"x","destination_key":"NAME"}`},
		"moveObject":         {`{"source_key":"NAME","destination_key":"x"}`, `{"source_key":"x","destination_key":"NAME"}`},
		"batchDeleteObjects": {`{"keys":["NAME"]}`},
		"presignPut":         {`{"key":"NAME"}`},
		"presignGet":         {`{"key":"NAME"}`},
		"createMultipart":    {`{"key":"NAME","size":5}`},
		"mintUploadToken":    {`{"prefix":"NAME"}`},
		"mintDownloadUrl":    {`{"key":"NAME"}`},
	}
	other := map[string]string{ // bodies that name none.
		"patchObjectAccess": `{"visibility":"public"}`, "patchObjectMetadata": `{"content_type":"text/plain"}`,
		"getMultipartPartUrls": `{"part_numbers":[1]}`, "completeUpload": `{"parts":[{"part_number":1,"etag":"x"}]}`,
		"putObject": "x", "createObject": "x", "intakeUpload": "x",
	}
	stores := map[string]struct {
		caps    func(*backend.Capabilities)
		refused map[string]bool
	}{
		"seaweedfs": {func(c *backend.Capabilities) { c.LeadingSlash, c.DoubleSlash = false, false }, map[string]bool{"/kyc/m": true, "kyc//m": true, `kyc\m`: true, "kyc/m": false}},
		"garage":    {func(c *backend.Capabilities) { c.LeadingSlash = false }, map[string]bool{"/kyc/m": true, "kyc//m": false, `kyc\m`: false, "kyc/m": false}},
		"aws":       {func(*backend.Capabilities) {}, map[string]bool{"/kyc/m": false, "kyc//m": false, `kyc\m`: false, "kyc/m": false}},
	}
	routes := 0
	for path, item := range doc.Paths.PathItems.FromOldest() {
		for method, o := range item.GetOperations().FromOldest() {
			op := o.OperationId
			if noFile[op] {
				continue
			}
			routes++
			for preset, st := range stores {
				t.Run(op+"/"+preset, func(t *testing.T) {
					for name, refused := range st.refused {
						bodies, inBody := named[op]
						if !inBody {
							bodies = []string{other[op]}
						}
						for _, body := range bodies {
							hn := newHarness(t)
							hn.useCaps(st.caps)
							target := strings.NewReplacer("{store}", "files", "{key}", url.PathEscape(name)).Replace(path)
							hdr := []string{"Authorization", hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite, auth.ObjectsDelete, auth.AccessWrite})}
							status, code := http.StatusBadRequest, `"code":"invalid_key"`
							switch {
							case strings.Contains(path, "{token}"):
								target = strings.Replace(path, "{token}", nameToken(t, hn, op, name), 1)
								hdr[1], status, code = "-", http.StatusUnauthorized, `"code":"token_invalid"`
							case op == "getPublicObject":
								hdr[1], status, code = "-", http.StatusNotFound, `"code":"not_found"`
							case op == "batchDeleteObjects":
								status = http.StatusOK
							case op == "listObjects" || op == "createObject":
								target += "?prefix=" + url.QueryEscape(name)
							case !inBody && !strings.Contains(path, "{key}"):
								t.Fatal("this test does not know how the route names a file")
							}
							if strings.HasPrefix(body, "{") {
								hdr = append(hdr, "Content-Type", "application/json")
							}
							body = strings.ReplaceAll(body, "NAME", strings.ReplaceAll(name, `\`, `\\`))
							before := len(hn.mem.Calls())
							r := hn.obj(strings.ToUpper(method), target, []byte(body), hdr...)
							got := r.Status == status && (method == "head" || strings.Contains(string(r.Body), code))
							if op == "getPublicObject" { // it says 404 to everything: what counts is that the store is not asked.
								got = got && len(hn.mem.Calls()) == before
							}
							if got != refused {
								t.Errorf("%s %s: %d %s, refused = %v, want %v", name, body, r.Status, r.Body, got, refused)
							}
							if calls := hn.mem.Calls()[before:]; refused && len(calls) != 0 {
								t.Errorf("%s: backend calls %v", name, calls)
							}
						}
					}
				})
			}
		}
	}
	if routes != 23 {
		t.Errorf("%d routes name a file, want 23", routes)
	}
}

// nameToken makes the token that op takes, for a file or a prefix called name.
// A release without this check may have made it.
func nameToken(t *testing.T, hn *harness, op, name string) string {
	t.Helper()
	var s string
	var err error
	up := token.Upload{ID: accID, Store: "files", Mode: token.Direct, Class: backend.ClassNone, ObjectID: accID}
	switch op {
	case "getSignedDownload":
		s, _, err = hn.tokens.Ring.MintDownload(token.Download{Store: "files", Key: mustKey(t, name), Class: backend.ClassNone}, time.Minute)
	case "intakeUpload":
		up.Mode, up.Prefix, up.ObjectID = token.Intake, mustPrefix(t, name), ""
		s, _, err = hn.tokens.Ring.MintUpload(up, time.Minute)
	default:
		up.Key, up.UploadID, up.Size, up.SizeSet = mustKey(t, name), "u1", 5, true
		s, _, err = hn.tokens.Ring.MintUpload(up, time.Minute)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestOtherNameDetail: the answer says what is wrong, without the name.
func TestOtherNameDetail(t *testing.T) {
	hn := newHarness(t)
	hn.useCaps(func(c *backend.Capabilities) { c.DoubleSlash = false })
	for _, target := range []string{objBase + "SECRET%2F%2Fm", "/v1/stores/files/objects?prefix=SECRET%2F%2F"} {
		r := hn.obj(http.MethodGet, target, nil)
		hn.wantProblem(r, http.StatusBadRequest, "invalid_key")
		if s := string(r.Body); !strings.Contains(s, "reads the name as another one") || strings.Contains(s, "SECRET") {
			t.Errorf("%s: %s", target, s)
		}
	}
	rec := httptest.NewRecorder()
	badName(rec, httptest.NewRequest(http.MethodGet, "/", nil), nil, "The prefix is not valid.")
	if !strings.Contains(rec.Body.String(), "The prefix is not valid.") {
		t.Errorf("any other fault: %s", rec.Body)
	}
}
