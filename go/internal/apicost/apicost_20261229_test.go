package apicost

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Struct-decoding GraphQL servers accept "Query" beside
// "query" (amplify already judges both spellings), so a
// deep document under a capitalised envelope key — JSON,
// form or ?Query= — was invisible to the depth verdict.
func TestGraphQLQueryKeyCaseInsensitive20261229(t *testing.T) {
	deep := "query { a { b { c { d { e { f { g { h { i { j { k } } } } } } } } } } }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			fmt.Sprintf(`{"Query":%q}`, deep), `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-form", 200,
			"Query="+url.QueryEscape(deep), `{"data":{}}`),
		ex("alice", "GET", "http://h.test/graphql-get?Query="+url.QueryEscape(deep),
			200, "", `{"data":{}}`),
	})
	depth := 0
	for _, e := range entries {
		if e.Verdict == VerdictExpensiveGraphQLServe && e.Kind == KindGraphQLDepth {
			depth++
		}
	}
	if depth != 3 {
		t.Fatalf("capitalised Query envelopes: %d depth entries, want 3: %+v", depth, entries)
	}

	// Positive controls: a lookalike key that is not the
	// envelope key, and a shallow document under the
	// capitalised key, stay quiet; the plain spelling
	// still measures.
	quiet := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			fmt.Sprintf(`{"queryx":%q}`, deep), `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"Query":"query { user { id } }"}`, `{"data":{}}`),
	})
	if len(quiet) != 0 {
		t.Fatalf("benign lookalikes invented cost: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			fmt.Sprintf(`{"query":%q}`, deep), `{"data":{}}`),
	})
	if find(loud, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("plain query envelope lost: %+v", loud)
	}
}
