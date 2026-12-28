package cachestorageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: aggregation is origin-scoped, but
// the sort had no origin tiebreak, so two origins with
// the same template/method/verdict ordered by map
// iteration — nondeterministic output.
func TestReview20261228DeterministicOriginOrder(t *testing.T) {
	in := []models.Exchange{
		reviewEx("alice", "GET", "https://one.example.test/x"),
		reviewEx("bob", "GET", "https://two.example.test/x"),
	}
	for i := 0; i < 50; i++ {
		got := Analyze(in)
		if len(got) != 2 || len(got[0].Identities) != 1 ||
			got[0].Identities[0] != "alice" {
			t.Fatalf("run %d: origin order not deterministic: %+v", i, got)
		}
	}
	// Loopback spellings and a zero-padded default port
	// are one origin and must pool, not split.
	one := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://localhost/x"),
		reviewEx("alice", "GET", "https://2130706433/x"),
		reviewEx("alice", "GET", "https://localhost:0443/x"),
	})
	if len(one) != 1 || one[0].Hits != 3 {
		t.Fatalf("loopback/port spellings split one origin: %+v", one)
	}
}

// Review 2026-12-28: a disguised Content-Type name or
// value evaded the HTML-vs-script judgement in both
// directions (models lookup is ASCII-exact): a text/plain
// page quoting a script flagged, and a real script whose
// text contains a script tag was read as HTML and missed.
func TestReview20261228DisguisedContentType(t *testing.T) {
	plain := reviewEx("alice", "GET", "https://app.example.test/x")
	plain.ResponseBody = `<script>caches.open('v1')</script>`
	plain.ResponseHeaders = []models.HeaderRecord{
		{Name: "ｃontent-type", Present: true, Value: "text/plain"},
	}
	if got := Analyze([]models.Exchange{plain}); len(got) != 0 {
		t.Fatalf("disguised text/plain quoted script flagged: %+v", got)
	}
	plain.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "ｔext/plain"},
	}
	if got := Analyze([]models.Exchange{plain}); len(got) != 0 {
		t.Fatalf("fullwidth text/plain value quoted script flagged: %+v", got)
	}
	script := reviewEx("alice", "GET", "https://app.example.test/x.js")
	script.ResponseBody = `const s="<script>x</script>"; caches.open('v1')`
	script.ResponseHeaders = []models.HeaderRecord{
		{Name: "ｃontent-type", Present: true, Value: "text/javascript"},
	}
	if got := Analyze([]models.Exchange{script}); len(got) != 1 {
		t.Fatalf("disguised javascript content-type missed real call: %+v", got)
	}
	// Positive control: an HTML page still inventories.
	page := reviewEx("alice", "GET", "https://app.example.test/x")
	page.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
	}
	if got := Analyze([]models.Exchange{page}); len(got) != 1 {
		t.Fatalf("html positive control broken: %+v", got)
	}
}

// Review 2026-12-28: parenthesised global spellings and
// SVG animation event handlers are executable shapes
// that evaded the scan; a case-twin identity split.
func TestReview20261228ParenthesisedAndHandlers(t *testing.T) {
	for _, body := range []string{
		`<script>(caches).open('v1')</script>`,
		`<script>(window.caches).match(req)</script>`,
		`<script>(caches.open)('v1')</script>`,
		`<svg><animate onbegin="caches.open('v1')"></animate></svg>`,
		`<div onmouseenter="caches.open('v1')">x</div>`,
	} {
		e := reviewEx("alice", "GET", "https://app.example.test/x")
		e.ResponseBody = body
		if got := Analyze([]models.Exchange{e}); len(got) != 1 {
			t.Fatalf("executable shape missed %q: %+v", body, got)
		}
	}
	// Positive controls: member lookalikes and a bare
	// reference stay inert.
	for _, body := range []string{
		`<script>(foo.caches).open('v1')</script>`,
		`<script>const f=caches.open;</script>`,
	} {
		e := reviewEx("alice", "GET", "https://app.example.test/x")
		e.ResponseBody = body
		if got := Analyze([]models.Exchange{e}); len(got) != 0 {
			t.Fatalf("inert shape flagged %q: %+v", body, got)
		}
	}
	got := Analyze([]models.Exchange{
		reviewEx("Alice", "GET", "https://app.example.test/x"),
		reviewEx("alice", "GET", "https://app.example.test/x"),
	})
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		!strings.EqualFold(got[0].Identities[0], "alice") {
		t.Fatalf("case-twin identity split: %+v", got)
	}
}
