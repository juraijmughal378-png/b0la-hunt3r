package apicost

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave43Ex(url, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", URL: url,
		Status: 200, RequestBody: req, ResponseBody: resp}
}

// Reviewer second pass: $-prefixed OData/LoopBack page
// parameters size a page exactly like their bare names,
// and $skip marks pagination as requested.
func TestWave43DollarPrefixedPagination(t *testing.T) {
	for _, url := range []string{
		"https://lab/api/items?$top=5000",
		"https://lab/api/items?$limit=5000",
		"https://lab/api/items?$top=10",
	} {
		entries := Analyze([]models.Exchange{wave43Ex(url, "", "{}")})
		want := 1
		if strings.HasSuffix(url, "=10") {
			want = 0
		}
		if len(entries) != want {
			t.Fatalf("%s: %+v", url, entries)
		}
		if want == 1 && entries[0].Verdict != VerdictLargePageServed {
			t.Fatalf("%s verdict: %+v", url, entries)
		}
	}
	bigList := "[" + strings.Repeat("1,", LargeListThreshold-1) + "1]"
	if entries := Analyze([]models.Exchange{
		wave43Ex("https://lab/api/items?$skip=0", "", bigList),
	}); len(entries) != 0 {
		t.Fatalf("$skip must suppress unpaginated list: %+v", entries)
	}
}

// A BOM after leading whitespace still opens a JSON body,
// and tab/newline inside a recorded URL are stripped by
// WHATWG URL parsing before the server sees the query.
func TestWave43BOMAndURLWhitespace(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave43Ex("https://lab/api/items", " \ufeff{\"limit\":5000}", "{}"),
	})
	if len(entries) != 1 || entries[0].Kind != KindPaginationLimit {
		t.Fatalf("whitespace+BOM JSON body missed: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		wave43Ex("https://lab/api/items?lim\tit=5000", "", "{}"),
	})
	if len(entries) != 1 || entries[0].Kind != KindPaginationLimit {
		t.Fatalf("tab-split query name missed: %+v", entries)
	}
}

// Raw GraphQL may open with comment lines, and a comment
// ends at CR as well as LF, so neither hides the executed
// selection set that follows.
func TestWave43GraphQLComments(t *testing.T) {
	deep := "query { " + strings.Repeat("a { ", 12) + "x " +
		strings.Repeat("} ", 12) + "}"
	entries := Analyze([]models.Exchange{
		wave43Ex("https://lab/graphql", "# hello\r\n"+deep, "{}"),
	})
	if len(entries) != 1 || entries[0].Kind != KindGraphQLDepth {
		t.Fatalf("comment-led raw GraphQL missed: %+v", entries)
	}
	crComment := `{"query":"query { # c\r ` +
		strings.Repeat("a { ", 12) + "x " + strings.Repeat("} ", 12) + `}"}`
	entries = Analyze([]models.Exchange{
		wave43Ex("https://lab/graphql", crComment, "{}"),
	})
	if len(entries) != 1 || entries[0].Kind != KindGraphQLDepth {
		t.Fatalf("CR-terminated comment hid depth: %+v", entries)
	}
}

// A fragment definition's directive arguments may carry
// input-object braces; the selection set is the first
// brace outside parentheses. An unused such fragment
// contributes nothing, a spread one counts in place.
func TestWave43FragmentDirectiveBraces(t *testing.T) {
	aliases := strings.Repeat("a: b ", 25)
	unused := `{"query":"query { user } fragment F on T @dir(arg:{x:1}) { ` +
		aliases + `}"}`
	if entries := Analyze([]models.Exchange{
		wave43Ex("https://lab/graphql", unused, "{}"),
	}); len(entries) != 0 {
		t.Fatalf("unused directive-carrying fragment counted: %+v", entries)
	}
	used := `{"query":"query { ...F } fragment F on T @dir(arg:{x:1}) { ` +
		aliases + `}"}`
	entries := Analyze([]models.Exchange{
		wave43Ex("https://lab/graphql", used, "{}"),
	})
	if len(entries) != 1 || entries[0].Kind != KindGraphQLAliases ||
		entries[0].MaxObserved != 25 {
		t.Fatalf("spread directive-carrying fragment missed: %+v", entries)
	}
}
