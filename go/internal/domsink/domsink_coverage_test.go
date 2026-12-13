package domsink

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The javascript: URI verdict has its own Detail wording,
// distinct from the sink-based verdicts: it must name the
// activation risk, carry the hit/identity/status summary,
// and keep the signal-only + fix framing.
func TestCoverageJavaScriptURIDetail(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/page",
			ResponseBody: `<a href="javascript:doThing()">x</a>`},
		{IdentityLabel: "bob", Method: "get", Status: 201,
			URL:          "https://app.example.test/page",
			ResponseBody: `<form action='  JAVASCRIPT:doOther()'></form>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/frame",
			ResponseBody: `<iframe src = "javascript:frame()"></iframe>`},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// Same loudness and method: /frame sorts before /page.
	if entries[0].Template != "/frame" || entries[1].Template != "/page" {
		t.Fatalf("order = %q, %q", entries[0].Template, entries[1].Template)
	}
	pageEntry := entries[1]
	if pageEntry.Verdict != VerdictJavaScriptURI || !pageEntry.Loud ||
		pageEntry.Hits != 2 ||
		!reflect.DeepEqual(pageEntry.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(pageEntry.Statuses, []int{200, 201}) ||
		!reflect.DeepEqual(pageEntry.Sinks, []string{"javascript-uri"}) ||
		len(pageEntry.Sources) != 0 {
		t.Fatalf("aggregated entry = %+v", pageEntry)
	}
	d := pageEntry.Detail()
	for _, want := range []string{
		"GET /page", "javascript: URI", "2 hit(s)",
		"identities alice, bob", "statuses [200 201]",
		"signal only", "fix if not",
	} {
		if !strings.Contains(d, want) {
			t.Fatalf("detail %q missing %q", d, want)
		}
	}
	// A plain https link is not a javascript: URI.
	if got := Analyze([]models.Exchange{
		page(`<a href="https://app.example.test/next">x</a>`),
	}); len(got) != 0 {
		t.Fatalf("https link flagged: %+v", got)
	}
}

// A body carrying every loud shape at once yields one entry
// per verdict, ordered by verdict name when loudness,
// method and template all tie.
func TestCoverageAllLoudVerdictsTogether(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<a href="javascript:go()">x</a>` +
			`<script>eval(location.hash); el.innerHTML = location.hash;</script>`),
	})
	want := []string{VerdictEvalFamily, VerdictJavaScriptURI, VerdictSourceAndSink}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict || !entries[i].Loud {
			t.Fatalf("entries[%d] = %+v, want verdict %s", i, entries[i], verdict)
		}
	}
}

// Only the first maxBodyScan bytes are scanned: a sink
// beyond the cap is invisible, and a source beyond the cap
// cannot upgrade a visible sink to source-and-sink.
func TestCoverageBodyScanCap(t *testing.T) {
	padding := strings.Repeat("a", maxBodyScan)

	// Sink entirely beyond the cap: nothing inventoried.
	if entries := Analyze([]models.Exchange{
		page(padding + `<script>eval(code);</script>`),
	}); len(entries) != 0 {
		t.Fatalf("sink beyond cap flagged: %+v", entries)
	}

	// Sink before the cap in an oversized body: still seen.
	entries := Analyze([]models.Exchange{
		page(`<script>eval(code);</script>` + padding),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("entries = %+v", entries)
	}

	// Visible sink, source pushed beyond the cap: the
	// verdict stays quiet sink-only, not source-and-sink.
	entries = Analyze([]models.Exchange{
		page(`<script>el.innerHTML = x;</script>` + padding +
			`<script>var h = location.hash;</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSinkOnly ||
		entries[0].Loud || len(entries[0].Sources) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

// Within one loudness class, entries order by method and
// then template, regardless of input order.
func TestCoverageSortByMethodThenTemplate(t *testing.T) {
	sink := `<script>el.innerHTML = x;</script>`
	mk := func(method, path string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: method,
			Status: 200, URL: "https://app.example.test" + path,
			ResponseBody: sink}
	}
	entries := Analyze([]models.Exchange{
		mk("POST", "/b"),
		mk("GET", "/z"),
		mk("GET", "/a"),
		mk("DELETE", "/a"),
		mk("POST", "/a"),
	})
	want := []struct{ method, template string }{
		{"DELETE", "/a"},
		{"GET", "/a"},
		{"GET", "/z"},
		{"POST", "/a"},
		{"POST", "/b"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Method != w.method || entries[i].Template != w.template {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Method, entries[i].Template, w.method, w.template)
		}
	}
}

// Matrix parameters are dropped before ID folding, a
// segment that is only a matrix parameter disappears, and
// UUID / 24-hex segments fold to {id} so the same page
// groups together across identities.
func TestCoverageTemplateMatrixAndIDShapes(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.example.test/users/42;jsessionid=abc/profile":                 "/users/{id}/profile",
		"https://app.example.test/app/;jsessionid=abc/dashboard":                   "/app/dashboard",
		"https://app.example.test/;jsessionid=abc":                                 "/",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000":      "/users/{id}",
		"https://app.example.test/items/0123456789abcdef01234567":                  "/items/{id}",
		"https://app.example.test/items/0123456789ABCDEF01234567":                  "/items/{id}",
		"https://app.example.test/items/0123456789aBcDeF01234567;v=2":              "/items/{id}",
		"https://app.example.test":                                                 "/",
		"https://app.example.test/":                                                "/",
		"":                                                                         "/",
		"https://app.example.test/dashboard?next=/users/42":                        "/dashboard",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/edit": "/users/{id}/edit",
	} {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}

	// The same page under different UUIDs and a matrix
	// parameter aggregates into one entry.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000;jsessionid=a",
			ResponseBody: `<script>el.innerHTML = location.hash;</script>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/users/6ba7b810-9dad-11d1-80b4-00c04fd430c8",
			ResponseBody: `<script>el.innerHTML = location.hash;</script>`},
	})
	if len(entries) != 1 || entries[0].Template != "/users/{id}" ||
		entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

// isIDShaped accepts digit, UUID and 24-hex segments and
// rejects near misses: wrong dash positions, non-hex
// characters anywhere in a 24-char segment, and hex
// segments of the wrong length.
func TestCoverageIsIDShaped(t *testing.T) {
	for seg, want := range map[string]bool{
		"42":                                   true,
		"0":                                    true,
		"":                                     false,
		"dashboard":                            false,
		"42a":                                  false,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"550e8400xe29b-41d4-a716-446655440000": false, // dash missing at 8
		"550e8400-e29bx41d4-a716-446655440000": false, // dash missing at 13
		"0123456789abcdef01234567":             true,
		"0123456789ABCDEF01234567":             true,
		"g123456789abcdef01234567":             false, // non-hex at start
		"0123456789abcdef0123456z":             false, // non-hex at end
		"0123456789ab-def01234567":             false, // punctuation inside
		"0123456789abcdef0123456":              false, // 23 hex chars
		"0123456789abcdef012345678":            false, // 25 hex chars
	} {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

// Status boundaries, empty inputs and method normalisation:
// only 2xx bodies are scanned, nil/empty input yields an
// empty (non-nil) result, and method case/whitespace does
// not split a group.
func TestCoverageStatusBoundariesAndEmpty(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("Analyze(empty) = %+v", entries)
	}
	body := `<script>eval(code);</script>`
	for status, want := range map[int]int{
		199: 0, 200: 1, 204: 1, 299: 1, 300: 0, 404: 0, 0: 0,
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: status,
				URL: "https://app.example.test/x", ResponseBody: body},
		})
		if len(entries) != want {
			t.Fatalf("status %d entries = %+v, want %d", status, entries, want)
		}
	}
	// Empty body and source-only body produce nothing.
	for _, b := range []string{"", `<script>var h = location.hash;</script>`} {
		if entries := Analyze([]models.Exchange{page(b)}); len(entries) != 0 {
			t.Fatalf("body %q entries = %+v", b, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: " get ", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("method normalisation entries = %+v", entries)
	}
}
