package httpapi

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"

	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"
)

// opLog records which statuses of which operation the tests saw and checked
// against the contract.
type opLog struct {
	mu   sync.Mutex
	seen map[string]map[int]bool
}

var exercised = opLog{seen: map[string]map[int]bool{}}

func (l *opLog) add(op string, status int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[op] == nil {
		l.seen[op] = map[int]bool{}
	}
	l.seen[op][status] = true
}

// unexercised lists, as "operation status", every success the contract
// declares and no test got, and every operation without one.
func (l *opLog) unexercised(doc *v3.Document) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, item := range doc.Paths.PathItems.FromOldest() {
		for _, o := range item.GetOperations().FromOldest() {
			declared := false
			for code := range o.Responses.Codes.FromOldest() {
				n, err := strconv.Atoi(code)
				if err != nil || n >= 400 {
					continue
				}
				declared = true
				if !l.seen[o.OperationId][n] {
					out = append(out, o.OperationId+" "+code)
				}
			}
			if !declared {
				out = append(out, o.OperationId+" declares no success")
			}
		}
	}
	slices.Sort(out)
	return out
}

// TestMain fails a full run in which an operation of the contract never
// succeeded. A run of selected tests says nothing about that.
func TestMain(m *testing.M) {
	flag.Parse()
	code := m.Run()
	if code == 0 && !selected() {
		if specErr != nil || specDoc == nil {
			fmt.Fprintln(os.Stderr, "the contract was not loaded:", specErr)
			code = 1
		} else if missing := exercised.unexercised(specDoc); len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "no test got these successes of the contract: %q\n", missing)
			code = 1
		}
	}
	os.Exit(code)
}

// selected reports whether flags left out some of the tests.
func selected() bool {
	for _, name := range []string{"test.run", "test.skip", "test.list", "test.fuzz"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return true
		}
	}
	return testing.Short()
}
