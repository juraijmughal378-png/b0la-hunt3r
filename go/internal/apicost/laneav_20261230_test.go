package apicost

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AV wave7 (2026-12-30): a GraphQL connection argument
// sizes the page exactly like a limit parameter —
// users(first: 100000) literal, first: $n bound from the
// variables envelope, or a variable default — but only
// request parameters were judged, so the client-chosen page
// size inside the document was invisible. A small argument
// is pagination requested and must not read as unpaginated.
func TestLaneAVGraphQLPageSizeArgument(t *testing.T) {
	list := "[" + strings.TrimSuffix(strings.Repeat("1,", 150), ",") + "]"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"query":"query { users(first: 100000) { id } }"}`, `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-var", 200,
			`{"query":"query($n:Int){ users(first:$n){id} }","variables":{"n":100000}}`,
			`{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-default", 200,
			`{"query":"query($n:Int = 100000){ users(limit:$n){id} }"}`,
			`{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql-raw", 200,
			`query { users(first: 100000) { id } }`, `{"data":{}}`),
	})
	pages := 0
	for _, e := range entries {
		if e.Verdict == VerdictLargePageServed && e.Kind == KindPaginationLimit &&
			e.MaxObserved == 100000 {
			pages++
		}
	}
	if pages != 4 {
		t.Fatalf("graphql page-size arguments: %d large-page entries, want 4: %+v",
			pages, entries)
	}

	// Positive controls: a small argument stays quiet and
	// counts as pagination for the list verdict; the same
	// spelling inside a string literal, a skipped field or
	// an unspread fragment executes nothing; a plain limit
	// parameter still measures.
	quiet := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"query":"query { users(first: 10) { id } }"}`, `{"data":`+list+`}`),
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"query":"query { search(q: \"first: 100000\") { id } }"}`, `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"query":"query { users(first: 100000) @skip(if: true) { id } }"}`,
			`{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql", 200,
			`{"query":"query { user { id } } fragment F on Query { users(first: 100000) { id } }"}`,
			`{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql", 200,
			fmt.Sprintf(`{"query":%q,"variables":{"n":10}}`,
				"query($n:Int){ users(first:$n){id} }"), `{"data":{}}`),
	})
	if len(quiet) != 0 {
		t.Fatalf("benign graphql arguments invented cost: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/users?limit=100000", 200, "", `{}`),
	})
	if find(loud, VerdictLargePageServed) == nil {
		t.Fatalf("plain limit parameter lost: %+v", loud)
	}
}
