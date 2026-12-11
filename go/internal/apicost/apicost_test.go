package apicost

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: req, ResponseBody: resp}
}

func find(entries []Entry, verdict string) *Entry {
	for i := range entries {
		if entries[i].Verdict == verdict {
			return &entries[i]
		}
	}
	return nil
}

func TestLargePageServedQueryAndBody(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/items?limit=100000&token=secret-value", 200, "", `[]`),
		ex("bob", "POST", "http://h.test/api/search", 200, `{"page_size":5000,"q":"secret-value"}`, `{}`),
		ex("alice", "GET", "http://h.test/api/small?limit=50", 200, "", `[]`),
	})
	e := find(entries, VerdictLargePageServed)
	if e == nil || e.MaxObserved != 100000 || e.Param != "limit" {
		t.Fatalf("entries=%+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("want 2 groups (limit, page_size), got %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "secret-value") {
			t.Fatalf("value leaked: %s", e.Detail())
		}
	}
}

func TestLargePageSentinelAndRefusedAndInconclusive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/a?per_page=-1", 200, "", `[]`),
		ex("alice", "GET", "http://h.test/api/b?limit=99999", 400, "", `{}`),
		ex("alice", "GET", "http://h.test/api/c?limit=99999", 500, "", `{}`),
	})
	if find(entries, VerdictLargePageServed) == nil ||
		find(entries, VerdictRefused) == nil ||
		find(entries, VerdictInconclusive) == nil {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestUnpaginatedList(t *testing.T) {
	big := "[" + strings.Repeat(`{"id":1},`, 149) + `{"id":2}]`
	wrapped := `{"data":` + big + `}`
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/items", 200, "", big),
		ex("alice", "GET", "http://h.test/api/wrapped", 200, "", wrapped),
		// Paginated request: no unpaginated verdict even for a big list.
		ex("alice", "GET", "http://h.test/api/paged?limit=200", 200, "", big),
		// Small list: quiet.
		ex("alice", "GET", "http://h.test/api/small", 200, "", `[{"id":1}]`),
	})
	count := 0
	for _, e := range entries {
		if e.Verdict == VerdictUnpaginatedListServed {
			count++
			if e.MaxObserved != 150 {
				t.Fatalf("max=%d", e.MaxObserved)
			}
		}
	}
	if count != 2 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestExpensiveGraphQLDepthAndAliases(t *testing.T) {
	deep := "query { a { b { c { d { e { f { g { h { i { j { k } } } } } } } } } } }"
	aliases := "query { " + func() string {
		parts := make([]string, 25)
		for i := range parts {
			parts[i] = fmt.Sprintf("a%d: user { id }", i)
		}
		return strings.Join(parts, " ")
	}() + " }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			fmt.Sprintf(`{"query":%q}`, deep), `{"data":{}}`),
		ex("alice", "POST", "http://h.test/graphql2", 200,
			fmt.Sprintf(`{"query":%q}`, aliases), `{"data":{}}`),
		// Braces inside a string literal must not count as depth.
		ex("alice", "POST", "http://h.test/graphql3", 200,
			`{"query":"query { search(q: \"{{{{{{{{{{{\") { id } }"}`, `{"data":{}}`),
		// Persisted envelope: no text, honestly not judged.
		ex("alice", "POST", "http://h.test/graphql4", 200,
			`{"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}`, `{"data":{}}`),
	})
	kinds := map[string]bool{}
	for _, e := range entries {
		if e.Verdict == VerdictExpensiveGraphQLServe {
			kinds[e.Kind] = true
		}
	}
	if !kinds[KindGraphQLDepth] || !kinds[KindGraphQLAliases] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestLargeResponseAndRepeatedExpensive(t *testing.T) {
	big := strings.Repeat("x", LargeResponseThreshold+1)
	expensive := strings.Repeat("y", ExpensiveResponseThreshold+1)
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://h.test/api/export", 200, "", big),
	}
	for i := 0; i < RepeatThreshold; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", "http://h.test/api/report?token=secret-value", 200, "", expensive))
	}
	// Same request from another identity, below threshold: no repeat entry for bob.
	for i := 0; i < RepeatThreshold-1; i++ {
		exchanges = append(exchanges,
			ex("bob", "GET", "http://h.test/api/report?token=secret-value", 200, "", expensive))
	}
	entries := Analyze(exchanges)
	if find(entries, VerdictLargeResponseServed) == nil {
		t.Fatalf("no large response: %+v", entries)
	}
	r := find(entries, VerdictRepeatedExpensive)
	if r == nil || r.MaxObserved != RepeatThreshold || len(r.Identities) != 1 {
		t.Fatalf("repeat=%+v entries=%+v", r, entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "secret-value") {
			t.Fatalf("value leaked: %s", e.Detail())
		}
	}
}

func TestQuietTrafficAndDeterministicOrder(t *testing.T) {
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/items?limit=20&page=2", 200, "", `[{"id":1}]`),
	}); len(entries) != 0 {
		t.Fatalf("quiet traffic flagged: %+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil flagged: %+v", entries)
	}
}
