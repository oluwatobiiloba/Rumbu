package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/frozen"
)

// TestFrozenRecord holds the audit record: archived logs and the v0.7 table
// share its form (ADR 0016). A new optional field keeps v at 1.
func TestFrozenRecord(t *testing.T) {
	lines := append(frozen.JSONFields("field ", reflect.TypeFor[Record]()), frozen.JSONFields("actor field ", reflect.TypeFor[Actor]())...)
	// The constants come from the source, so a new one cannot be forgotten here.
	f, err := parser.ParseFile(token.NewFileSet(), "record.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		v, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range v.Names {
			lit, ok := v.Values[i].(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s is not a literal", name.Name)
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case strings.HasPrefix(name.Name, "Event"):
				lines = append(lines, "event "+val)
			case strings.HasPrefix(name.Name, "Outcome"):
				lines = append(lines, "outcome "+val)
			default:
				t.Errorf("%s is neither an event nor an outcome", name.Name)
			}
		}
		return true
	})
	frozen.Check(t, "record", lines)
}
