package apicost

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The Apollo upload shape wraps the GraphQL envelope
// itself in an "operations" field — urlencoded,
// multipart form-data, or a JSON-in-JSON string — and
// amplify already measures that wrapper. Here only a
// bare "query" envelope was read, so a deep document
// riding inside operations was invisible to the depth
// verdict however it was wrapped. Duplicate operations
// fields are variants judged worst-first, like
// duplicate JSON keys.
func TestGraphQLOperationsWrapper20261229c(t *testing.T) {
	deep := "query { a { b { c { d { e { f { g { h { i { j { k } } } } } } } } } } }"
	envelope := fmt.Sprintf(`{"query":%q}`, deep)
	benign := `{"query":"query { user { id } }"}`
	multipart := "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n" +
		envelope + "\r\n--b--\r\n"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql-form", 200,
			"operations="+url.QueryEscape(benign)+
				"&operations="+url.QueryEscape(envelope), `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-multipart", 200,
			multipart, `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-json-string", 200,
			fmt.Sprintf(`{"operations":%q}`, envelope), `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-json-batch", 200,
			fmt.Sprintf(`{"operations":[%s]}`, envelope), `{"data":{}}`),
	})
	depth := 0
	for _, e := range entries {
		if e.Verdict == VerdictExpensiveGraphQLServe && e.Kind == KindGraphQLDepth {
			depth++
		}
	}
	if depth != 4 {
		t.Fatalf("operations-wrapped documents: %d depth entries, want 4: %+v", depth, entries)
	}

	// Positive controls: a shallow document inside the
	// wrapper and a lookalike field that is not the
	// wrapper stay quiet; the plain envelope still
	// measures.
	quiet := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql-form", 200,
			"operations="+url.QueryEscape(benign), `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-json-string", 200,
			fmt.Sprintf(`{"operationsx":%q}`, envelope), `{"data":{}}`),
	})
	if len(quiet) != 0 {
		t.Fatalf("benign lookalikes invented cost: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200, envelope, `{"data":{}}`),
	})
	if find(loud, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("plain query envelope lost: %+v", loud)
	}
}
