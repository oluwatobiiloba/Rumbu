package obs

import (
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

var descForm = regexp.MustCompile(`fqName: "(rumbufs_[a-z_]+)".*variableLabels: \{([a-z_,]*)\}`)

// TestFrozenMetrics holds the metric names and labels dashboards and alerts use.
func TestFrozenMetrics(t *testing.T) {
	ch := make(chan *prometheus.Desc, 200)
	NewMetrics().Registry.Describe(ch)
	close(ch)
	var lines []string
	for d := range ch {
		m := descForm.FindStringSubmatch(d.String())
		if m == nil {
			if strings.Contains(d.String(), "rumbufs_") {
				t.Errorf("cannot read %s", d)
			}
			continue // the Go and process collectors.
		}
		lines = append(lines, m[1]+"{"+m[2]+"}")
	}
	frozen.Check(t, "metrics", lines)
}
