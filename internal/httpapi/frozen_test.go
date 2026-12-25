package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenProblems holds the wire form of every problem: clients match on
// type and code (R220).
func TestFrozenProblems(t *testing.T) {
	var lines []string
	for c, e := range catalogue {
		w := httptest.NewRecorder()
		writeProblem(w, httptest.NewRequest(http.MethodGet, "/", nil), c, "")
		var p struct {
			Type, Title, Code string
			Status            int
		}
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if p.Status != e.Status || w.Code != e.Status {
			t.Errorf("%s: status %d in the body, %d on the wire, want %d", c, p.Status, w.Code, e.Status)
		}
		lines = append(lines, fmt.Sprintf("%s %d %q %s", p.Code, p.Status, p.Title, p.Type))
	}
	frozen.Check(t, "problems", lines)
}

func TestFrozenActors(t *testing.T) {
	frozen.Check(t, "actors", []string{actorAPIKey, actorSignedURL, actorUploadToken})
}
