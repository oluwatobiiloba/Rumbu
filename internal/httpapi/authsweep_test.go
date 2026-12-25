package httpapi

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/auth"
)

// TestEveryKeyRouteRefuses reads the contract, not a list: a route added
// later is tested as soon as it is in the spec. Without an API key it answers
// 401, and with a key that lacks one of its scopes 403, before any backend call.
func TestEveryKeyRouteRefuses(t *testing.T) {
	_, doc := loadSpec(t)
	all := []auth.Scope{auth.ObjectsRead, auth.ObjectsWrite, auth.ObjectsDelete, auth.AccessWrite}
	fill := strings.NewReplacer("{store}", "files", "{key}", "a.txt")
	routes := 0
	for path, item := range doc.Paths.PathItems.FromOldest() {
		for method, o := range item.GetOperations().FromOldest() {
			if len(o.Security) == 0 {
				continue
			}
			routes++
			var needs []auth.Scope
			for _, req := range o.Security {
				for _, scopes := range req.Requirements.FromOldest() {
					for _, s := range scopes {
						needs = append(needs, auth.Scope(s))
					}
				}
			}
			t.Run(o.OperationId, func(t *testing.T) {
				if len(needs) == 0 {
					t.Fatal("the contract names no scope")
				}
				hn := newHarness(t)
				refused := func(authz string, status int, code string) {
					t.Helper()
					r := httptest.NewRequest(strings.ToUpper(method), fill.Replace(path), strings.NewReader("{}"))
					r.Header.Set("Content-Type", "application/json")
					if authz != "" {
						r.Header.Set("Authorization", authz)
					}
					rec := serveReq(hn.h, r)
					resp := reply{rec.Code, rec.Header()}
					checkContract(t, r, resp.http(), rec.Body.Bytes()) //nolint:bodyclose // http.NoBody; nothing to close.
					if rec.Code != status || (r.Method != http.MethodHead && !strings.Contains(rec.Body.String(), `"code":"`+code+`"`)) {
						t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body, status, code)
					}
					if n := len(hn.mem.Calls()); n != 0 {
						t.Errorf("%d backend calls before the refusal", n)
					}
				}
				refused("", http.StatusUnauthorized, "unauthenticated")
				for _, missing := range needs {
					rest := slices.DeleteFunc(slices.Clone(all), func(s auth.Scope) bool { return s == missing })
					refused(hn.addKey(rest), http.StatusForbidden, "scope_missing")
				}
			})
		}
	}
	if routes != 17 {
		t.Errorf("%d routes need an API key, want 17", routes)
	}
}
