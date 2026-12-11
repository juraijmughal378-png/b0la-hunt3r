package pageable

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, respBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, ResponseBody: respBody}
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func TestLargePageServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=25", 200, `[]`),
	})
	seen := verdicts(entries)
	if !seen[VerdictLargePage] || len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].MaxPageSize != 5000 || entries[0].Param != "limit" {
		t.Fatalf("max/param wrong: %+v", entries[0])
	}
	if !strings.Contains(entries[0].Detail(), "5000") {
		t.Fatalf("detail should carry the size: %s", entries[0].Detail())
	}
}

func TestPageSizeBoundary(t *testing.T) {
	// 999 is below the threshold; 1000 is the threshold.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=999", 200, `[]`),
	})
	if verdicts(entries)[VerdictLargePage] {
		t.Fatalf("999 must not flag: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?page_size=1000", 200, `[]`),
	})
	if !verdicts(entries)[VerdictLargePage] {
		t.Fatalf("1000 must flag: %+v", entries)
	}
}

func TestRefusedLargePageNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000", 400, `{"error":"limit too large"}`),
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000", 429, ``),
	})
	if len(entries) != 0 {
		t.Fatalf("refused pages are evidence the cap works: %+v", entries)
	}
}

func TestDeepOffsetAndDeepPage(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?offset=20000", 200, `[]`),
		ex("bob", "GET", "https://api.example.test/v1/orders?page=150", 200, `[]`),
	})
	seen := verdicts(entries)
	if !seen[VerdictDeepOffset] || len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	// One entry per (method, template, verdict): both shapes
	// land in the same entry, deepest of each kept.
	if entries[0].MaxOffset != 20000 || entries[0].MaxPage != 150 {
		t.Fatalf("deepest values wrong: %+v", entries[0])
	}
}

func TestUnpagedListArrayAndWrapped(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200,
			`[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5},{"id":6},{"id":7},{"id":8},{"id":9},{"id":10},{"id":11}]`),
		ex("alice", "GET", "https://api.example.test/v1/items", 200,
			`{"total": 42, "items": [{},{},{},{},{},{},{},{},{},{},{}]}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictListUnpaged] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestSmallListNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200, `[{"id":1},{"id":2}]`),
		ex("alice", "GET", "https://api.example.test/v1/orders", 200, `{"ok": true}`),
		ex("alice", "GET", "https://api.example.test/v1/orders", 200, `not json at all`),
	})
	if len(entries) != 0 {
		t.Fatalf("small/non-list bodies must not flag: %+v", entries)
	}
}

func TestLargeUnpagedBody(t *testing.T) {
	big := strings.Repeat("x", 100000)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/report", 200, big),
		ex("alice", "GET", "https://api.example.test/v1/report?limit=10", 200, big),
	})
	seen := verdicts(entries)
	if !seen[VerdictLargeBody] || len(entries) != 1 {
		t.Fatalf("only the unpaged call flags: %+v", entries)
	}
	if entries[0].MaxBodyBytes != 100000 {
		t.Fatalf("body bytes wrong: %+v", entries[0])
	}
}

func TestNonGETAndBadParamsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=abc", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=-5", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/orders?offset=9999", 200, `[]`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestTemplateFolding(t *testing.T) {
	// Two IDs of the same collection fold to one entry.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111/orders?limit=2000", 200, `[]`),
		ex("alice", "GET", "https://api.example.test/v1/users/22222222-2222-2222-2222-222222222222/orders?limit=3000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].MaxPageSize != 3000 {
		t.Fatalf("entries=%+v", entries)
	}
	if strings.Contains(entries[0].Template, "11111111") {
		t.Fatalf("template must not carry an ID: %s", entries[0].Template)
	}
}

func TestEmptyInput(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
}
