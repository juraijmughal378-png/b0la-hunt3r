package cspreportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Single-quoted meta content lands in the second capture
// group of contentRe; the endpoint must still be judged.
func TestHardeningSingleQuotedMetaContent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<html><head><meta http-equiv='Content-Security-Policy' `+
				`content='report-uri https://reports.example.net/csp'>`+
				`</head><body>x</body></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginEndpoint ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "meta:report-uri:https-cross-origin" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

// An endpoint value that url.Parse rejects (bad percent
// escape) is inventoried as unparseable, never dropped
// and never guessed into a scheme verdict.
func TestHardeningUnparseableEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("report-uri https://app.example.test/%zz"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOtherSchemeEndpoint ||
		entries[0].Loud {
		t.Fatalf("meta entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "meta:report-uri:unparseable" {
		t.Fatalf("meta shapes = %v", entries[0].Shapes)
	}

	ex := page("https://app.example.test/settings", `<html></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Reporting-Endpoints", Present: true,
			Value: `csp="https://app.example.test/%zz"`},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictOtherSchemeEndpoint ||
		entries[0].Loud {
		t.Fatalf("header entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "header:reporting-endpoints:unparseable" {
		t.Fatalf("header shapes = %v", entries[0].Shapes)
	}
}

// The root path and a matrix-parameter-only path both
// collapse to the "/" template and aggregate together.
func TestHardeningRootTemplateAggregation(t *testing.T) {
	policy := `<meta http-equiv="Content-Security-Policy" ` +
		`content="report-uri /csp-report">`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/", policy),
		page("https://app.example.test/;jsessionid=abc", policy),
	})
	if len(entries) != 1 || entries[0].Template != "/" ||
		entries[0].Verdict != VerdictSameOriginEndpoint ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/"); got != "/" {
		t.Fatalf("templateOf(root) = %q", got)
	}
	if got := templateOf("https://app.example.test/;jsessionid=abc"); got != "/" {
		t.Fatalf("templateOf(matrix-only) = %q", got)
	}
}

// isHTML treats a recorded Content-Type as authoritative
// over body sniffing. Note: Analyze only calls isHTML
// when ResponseHeaders is nil, so the Content-Type branch
// is defensive today and is pinned here directly.
func TestHardeningIsHTMLContentType(t *testing.T) {
	withCT := func(ct string) models.Exchange {
		return models.Exchange{ResponseHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: ct},
		}}
	}
	cases := []struct {
		name string
		ex   models.Exchange
		body string
		want bool
	}{
		{"html CT, non-html body", withCT("text/html; charset=utf-8"), `{"a":1}`, true},
		{"html CT upper case", withCT("Text/HTML"), "", true},
		{"json CT, html body", withCT("application/json"), "<html></html>", false},
		{"empty CT falls back to sniff", withCT(""), "<html></html>", true},
		{"no headers, doctype", models.Exchange{}, "<!DOCTYPE html><p>x", true},
		{"no headers, plain", models.Exchange{}, "plain text", false},
	}
	for _, tc := range cases {
		if got := isHTML(tc.ex, tc.body); got != tc.want {
			t.Fatalf("%s: isHTML = %v, want %v", tc.name, got, tc.want)
		}
	}
	// A present-but-not-recorded Content-Type (Present
	// false) must not suppress body sniffing either.
	ex := models.Exchange{ResponseHeaders: []models.HeaderRecord{
		{Name: "Content-Type", Present: false, Value: "application/json"},
	}}
	if !isHTML(ex, "<html></html>") {
		t.Fatalf("absent CT suppressed body sniffing")
	}
}
