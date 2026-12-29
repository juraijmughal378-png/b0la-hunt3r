package apicost

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Duplicate keys are judged worst-first everywhere else
// in this package (limit fields, list fields, query
// envelopes), because parsers disagree on first vs last.
// The errors-only check decoded into a map, so a repeated
// "data" key kept only the last value: a response carrying
// real data beside errors, with a trailing "data":null
// duplicate, read as errors-only and the deep query that
// executed was suppressed. The batch mask had the same
// last-wins read per slot.
func TestGraphQLDuplicateDataKeyNotErrorsOnly20261229b(t *testing.T) {
	deep := "query { a { b { c { d { e { f { g { h { i { j { k } } } } } } } } } } }"
	envelope := fmt.Sprintf(`{"query":%q}`, deep)
	dupData := `{"data":{"a":1},"errors":[{"message":"x"}],"data":null}`

	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200, envelope, dupData),
	})
	if find(entries, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("duplicate data key suppressed executed query: %+v", entries)
	}
	// Batch slot with the same duplicate shape likewise
	// executed; the plain errors-only slot beside it did
	// not, so exactly the deep operation counts once.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			"["+envelope+","+envelope+"]",
			"["+dupData+","+`{"errors":[{"message":"x"}]}`+"]"),
	})
	if e := find(entries, VerdictExpensiveGraphQLServe); e == nil || e.Hits != 1 {
		t.Fatalf("batch duplicate data slot: %+v, want one served depth entry", entries)
	}

	// Positive controls: a genuinely errors-only body —
	// including one whose duplicate data keys are both
	// null — still suppresses; partial data beside errors
	// without duplicates still counts.
	for _, resp := range []string{
		`{"errors":[{"message":"x"}]}`,
		`{"data":null,"errors":[{"message":"x"}],"data":null}`,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", "http://h.test/graphql", 200, envelope, resp),
		})
		if find(entries, VerdictExpensiveGraphQLServe) != nil {
			t.Fatalf("resp %q executed nothing, got %+v", resp, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200, envelope,
			`{"data":{"a":1},"errors":[{"message":"x"}]}`),
	})
	if find(entries, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("partial execution lost: %+v", entries)
	}
}
