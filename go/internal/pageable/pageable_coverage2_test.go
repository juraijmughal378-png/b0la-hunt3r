package pageable

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's deep-offset vs
// deep-page wordings, Analyze's unparseable-URL skip,
// the sort's verdict tiebreak, and templateOf's
// unparseable-URL branch. The dead `case jsonx.Object`
// branch in listLength was removed in the same pass:
// jsonx.Parse only ever returns *Object. The existing
// ex() helper from pageable_test.go is reused.
func findEntry(t *testing.T, entries []Entry, verdict string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Verdict == verdict {
			return e
		}
	}
	t.Fatalf("no %s entry in %+v", verdict, entries)
	return Entry{}
}

func TestDetailDeepOffsetVsDeepPage(t *testing.T) {
	offset := findEntry(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?offset=20000", 200, "[]"),
	}), VerdictDeepOffset)
	if !strings.Contains(offset.Detail(), "deepest offset requested was 20000") {
		t.Fatalf("offset detail = %q", offset.Detail())
	}
	page := findEntry(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?page=150", 200, "[]"),
	}), VerdictDeepOffset)
	if !strings.Contains(page.Detail(), "deepest page requested was page 150") {
		t.Fatalf("page detail = %q", page.Detail())
	}
	if page.Param != "page" {
		t.Fatalf("page param = %q", page.Param)
	}
}

func TestAnalyzeSkipsUnparseableURL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url?limit=5000", 200, "[]"),
	})
	if len(entries) != 0 {
		t.Fatalf("unparseable URL must be skipped: %+v", entries)
	}
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("templateOf unparseable = %q, want /", got)
	}
}

func TestSortVerdictTiebreak(t *testing.T) {
	// One template producing two verdicts: same
	// template and method, so the verdict string
	// decides the order (deep_offset < large_page).
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000&offset=20000", 200, "[]"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Verdict != VerdictDeepOffset || entries[1].Verdict != VerdictLargePage {
		t.Fatalf("verdict tiebreak order = %v", entries)
	}
}
