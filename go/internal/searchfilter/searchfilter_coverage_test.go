package searchfilter

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the Detail branches and the
// parameter helpers the main tests do not reach.

func TestDetailBranches(t *testing.T) {
	// Deep filter by key count (not depth).
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[a]=1&filter[b]=2&filter[c]=3&filter[d]=4&filter[e]=5", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictDeepFilter && !strings.Contains(e.Detail(), "5 distinct filter keys") {
			t.Fatalf("detail: %s", e.Detail())
		}
		if e.Verdict == VerdictEndpoint && !strings.Contains(e.Detail(), "search-shaped endpoint served") {
			t.Fatalf("detail: %s", e.Detail())
		}
	}
	// Sort detail carries the parameter name.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?order_by=name", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictSort && !strings.Contains(e.Detail(), "order_by") {
			t.Fatalf("detail: %s", e.Detail())
		}
	}
	// Unknown verdict falls back to the seen line.
	e := Entry{Template: "/x", Method: "GET", Verdict: "nope", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "1 hit(s)") {
		t.Fatalf("fallback detail: %s", e.Detail())
	}
}

func TestSortParamOnlyMakesItSearchShaped(t *testing.T) {
	// No search token in the path, but a sort parameter
	// alone makes the request search-shaped.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?sort=price", 200),
	})
	if len(entries) != 2 { // endpoint + sort
		t.Fatalf("entries=%+v", entries)
	}
}

func TestFilterBracketKeyMakesItSearchShaped(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[status]=active", 200),
	})
	if len(entries) != 1 { // endpoint only
		t.Fatalf("entries=%+v", entries)
	}
	// A bracket key on a non-filter base is not a filter.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?other[x]=1", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestWildcardPercentEncoded(t *testing.T) {
	// "%25" decodes to "%": a lone percent wildcard.
	// A bare "%" in the raw query is an invalid escape
	// and Go's parser drops the value, so it is ignored
	// like any other unparseable input.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=%25", 200),
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=%", 200),
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=**", 200),
	})
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	if !seen[VerdictWildcard] {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictWildcard && e.Hits != 1 {
			t.Fatalf("wildcard hits wrong: %+v", e)
		}
	}
}

func TestDeepestFilterIgnoresNonFilterKeys(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?other[a][b][c]=1&q=x", 200),
	})
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	if seen[VerdictDeepFilter] {
		t.Fatalf("non-filter brackets must not flag: %+v", entries)
	}
}
