package contenttypeguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const covURL = "https://api.example.test/data"
const covBody = `{"ok":true}`
const covVerdict = VerdictTypeMatchesBody

func covWrap(in []models.Exchange) []models.Exchange {
	out := make([]models.Exchange, len(in))
	for i, ex := range in {
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "application/json"}}
		out[i] = ex
	}
	return out
}

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			covURL, covBody))
	}
	if entries := Analyze(covWrap(exchanges)); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze(covWrap([]models.Exchange{
		covExchange("bob", "GET", 299, covURL, covBody),
		covExchange("alice", "GET", 201, covURL, covBody),
		covExchange("alice", "GET", 201, covURL, covBody),
	}))
	e, ok := verdicts(entries)[covVerdict]
	if !ok || e.Hits < 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if !reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
}

func TestCoverageEmptyAndMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {covExchange("alice", "GET", 200, covURL, "")},
		"relative URL": {covExchange("alice", "GET", 200, "/x", covBody)},
		"hostless URL": {covExchange("alice", "GET", 200, "x", covBody)},
		"bad URL":      {covExchange("alice", "GET", 200, "https://exa mple.test/x", covBody)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(covWrap(exchanges)); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	// The JSON past the scan cap is unseen: the scanned
	// head shapes as text under a JSON type (wave 41 CU:
	// that mismatch is no longer silently suppressed).
	entries := Analyze(covWrap([]models.Exchange{
		covExchange("alice", "GET", 200, covURL, late),
	}))
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictDeclaredMismatch ||
		len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "json->text" {
		t.Fatalf("late entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstMethodTemplate(t *testing.T) {
	entries := Analyze(covWrap([]models.Exchange{
		covExchange("alice", "POST", 200, covURL, covBody),
		covExchange("alice", " get ", 200, covURL, covBody),
		covExchange("bob", "GET", 200, covURL, covBody),
	}))
	for i := 1; i < len(entries); i++ {
		a, b := entries[i-1], entries[i]
		if !a.Loud && b.Loud {
			t.Fatalf("loud not first: %+v", entries)
		}
		if a.Loud == b.Loud && a.Method > b.Method {
			t.Fatalf("method order: %+v", entries)
		}
	}
	// " get " aggregates with "GET".
	for _, e := range entries {
		if e.Method != strings.ToUpper(strings.TrimSpace(e.Method)) {
			t.Fatalf("method not normalised: %+v", e)
		}
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                "/",
		"https://app.example.test":        "/",
		"https://app.example.test/":       "/",
		"://bad-url":                      "/",
		"https://app.example.test/x":      "/x",
		"https://app.example.test/x?n=/y": "/x",
		"https://app.example.test//x//":   "/x",
		"https://app.example.test/x;jsessionid=abc123":                          "/x",
		"https://app.example.test/;jsessionid=abc123/x":                         "/x",
		"https://app.example.test/users/42/x":                                   "/users/{id}/x",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/x": "/users/{id}/x",
		"https://app.example.test/users/507f1f77bcf86cd799439011/x":             "/users/{id}/x",
		"https://app.example.test/users/gggggggggggggggggggggggg/x":             "/users/gggggggggggggggggggggggg/x",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isIDShaped("") || isIDShaped("12a") || !isIDShaped("0") ||
		isIDShaped("507f1f77bcf86cd79943901g") {
		t.Fatalf("isIDShaped edge mismatch")
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
}

func TestCoverageDetailZeroValue(t *testing.T) {
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageSniffAndDeclaredCategories(t *testing.T) {
	sniff := map[string]string{
		"\x89PNG....": "image", "\xff\xd8\xff..": "image",
		"GIF89a..": "image", "%PDF-1.7": "pdf",
		"PK\x03\x04..": "archive", "<svg></svg>": "svg",
		"<?xml version=\"1.0\"?><svg></svg>": "svg",
		"<?xml version=\"1.0\"?><root/>":     "xml",
		"<root/>":                            "xml", "[1,2]": "json", "{bad": "text",
		"hello world": "text", "\x00\x01\x02": "binary",
	}
	for body, want := range sniff {
		if got := sniffCategory(body); got != want {
			t.Fatalf("sniffCategory(%q) = %q, want %q", body, got, want)
		}
	}
	declared := map[string]string{
		"text/html": "html", "application/xhtml+xml": "html",
		"image/svg+xml": "svg", "application/vnd.x+json": "json",
		"application/atom+xml": "xml", "image/png": "image",
		"application/pdf": "pdf", "application/zip": "archive",
		"text/javascript": "script", "text/css": "style",
		"text/csv": "text", "application/octet-stream": "octet-stream",
		"application/x-planted": "other",
	}
	for ct, want := range declared {
		if got := declaredCategory(ct); got != want {
			t.Fatalf("declaredCategory(%q) = %q, want %q", ct, got, want)
		}
	}
	if !hasCharsetParam(`text/html; charset="utf-8"`) ||
		hasCharsetParam("text/html; charset=") ||
		hasCharsetParam("application/json") {
		t.Fatalf("hasCharsetParam mismatch")
	}
}

func TestCoverageCompatibleAndUnknown(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `var x = 1;`, "text/javascript; charset=utf-8"),
		page("https://app.example.test/a", "PK\x03\x04..",
			"application/octet-stream"),
		// Unknown declared type proves no disagreement.
		page("https://app.example.test/c", `hello`, "application/x-planted"),
		// SVG correctly declared.
		page("https://app.example.test/a", `<svg></svg>`, "image/svg+xml"),
	})
	by := verdicts(entries)
	if e := by[VerdictTypeMatchesBody]; e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}
