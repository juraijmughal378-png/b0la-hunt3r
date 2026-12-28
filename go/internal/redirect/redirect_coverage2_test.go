package redirect

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were templateOf's unparseable URL
// and ID segment, bodyRedirectParams' invalid JSON,
// depth cap and array walk, and the sort's param and
// location tiebreaks.
func TestTemplateOfEdges(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
	if got := templateOf("https://api.example.test/v1/orders/4242"); got != "/v1/orders/{id}" {
		t.Fatalf("numeric segment = %q", got)
	}
}

func TestBodyRedirectParamsEdges(t *testing.T) {
	if got := bodyRedirectParams("{invalid json"); len(got) != 0 {
		t.Fatalf("invalid JSON = %v", got)
	}
	// Array of objects: the walk descends into items.
	if got := bodyRedirectParams(`{"links": [{"next": "https://evil.example.test/"}]}`); len(got["next"]) != 1 {
		t.Fatalf("array params = %v", got)
	}
	// A redirect field nested past the walk bound
	// (depth 64, raised from 6 in review 2026-12-28)
	// is not collected.
	deep := strings.Repeat(`{"a":`, 70) + `{"next": "https://evil.example.test/"}` + strings.Repeat(`}`, 70)
	if got := bodyRedirectParams(deep); len(got) != 0 {
		t.Fatalf("over-deep params = %v, want none", got)
	}
	// Five deep is still collected.
	shallow := strings.Repeat(`{"a":`, 5) + `{"next": "https://evil.example.test/"}` + strings.Repeat(`}`, 5)
	if got := bodyRedirectParams(shallow); len(got["next"]) != 1 {
		t.Fatalf("depth-5 params = %v", got)
	}
}

func TestSortParamAndLocationTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Same template, same verdict (relative-only),
		// different params: param order decides.
		ex("alice", "GET", "http://lab/login?return_to=/home&next=/home", 200, ""),
		// Same template and param "next", body location:
		// location order decides (body < query).
		ex("alice", "POST", "http://lab/login", 200, `{"next": "/home"}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	if entries[0].Param != "next" || entries[0].Location != LocationBody {
		t.Fatalf("first = %s %s", entries[0].Param, entries[0].Location)
	}
	if entries[1].Param != "next" || entries[1].Location != LocationQuery {
		t.Fatalf("second = %s %s", entries[1].Param, entries[1].Location)
	}
	if entries[2].Param != "return_to" {
		t.Fatalf("third = %s", entries[2].Param)
	}
}
