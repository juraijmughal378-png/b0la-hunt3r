package searchfilter

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status}
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func TestSearchEndpointInventory(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=widget", 200),
		ex("alice", "GET", "https://api.example.test/v1/orders/42", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictEndpoint] || len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestResearchDoesNotMatchSearch(t *testing.T) {
	// "research" contains "search" as a substring but is
	// not a search token; with no search parameter it
	// must not flag.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/research/papers", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestDeepFilterNesting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[spec][weight][gt]=10", 200),
		ex("alice", "GET", "https://api.example.test/v1/products?filter[status]=active", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictDeepFilter] {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictDeepFilter && e.MaxDepth != 3 {
			t.Fatalf("depth wrong: %+v", e)
		}
	}
}

func TestManyFilterKeys(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[status]=a&filter[role]=b&filter[region]=c&filter[tier]=d&filter[flag]=e", 200),
		ex("alice", "GET", "https://api.example.test/v1/products?filter[status]=a&filter[role]=b", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictDeepFilter] {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictDeepFilter && e.MaxFilters != 5 {
			t.Fatalf("filter count wrong: %+v", e)
		}
	}
}

func TestSortServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?sort=price", 200),
		ex("alice", "GET", "https://api.example.test/v1/products?order_by=created", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictSort] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestWildcardSearch(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=*", 200),
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=", 200),
		ex("alice", "GET", "https://api.example.test/v1/products/search?q=widget", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictWildcard] {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictWildcard && e.Hits != 2 {
			t.Fatalf("wildcard hits wrong: %+v", e)
		}
	}
}

func TestRefusedDeepFilterNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/products?filter[a][b][c]=1", 400),
	})
	// Refused: no endpoint verdict either, since only
	// served successes count.
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestNonGETIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/products/search?q=widget", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestTemplateFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111/search?q=a", 200),
		ex("alice", "GET", "https://api.example.test/v1/users/22222222-2222-2222-2222-222222222222/search?q=b", 200),
	})
	if len(entries) != 1 || !strings.Contains(entries[0].Template, "{id}") {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
}
