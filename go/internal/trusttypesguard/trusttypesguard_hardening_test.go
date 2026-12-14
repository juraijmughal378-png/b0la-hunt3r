package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Ordering contract, exercised hard: many quiet GET
// entries across templates, each template carrying four
// different quiet verdicts, must come back sorted by
// template and then verdict name.
func TestHardeningSortTemplateThenVerdict(t *testing.T) {
	paths := []string{"alpha", "bravo", "charlie", "delta",
		"echo", "foxtrot", "golf", "hotel"}
	var exchanges []models.Exchange
	// Insert in reverse path order so the sort has real
	// work to do regardless of map iteration order.
	for i := len(paths) - 1; i >= 0; i-- {
		rawURL := "https://app.example.test/" + paths[i]

		absent := covExchange("alice", "GET", 200, rawURL, `<html></html>`)
		absent.ResponseHeaders = []models.HeaderRecord{}
		exchanges = append(exchanges, absent)

		exchanges = append(exchanges, covExchange("alice", "GET", 200, rawURL,
			`<meta http-equiv="Content-Security-Policy" `+
				`content="require-trusted-types-for 'script'">`))

		exchanges = append(exchanges, covExchange("alice", "GET", 200, rawURL,
			`<meta http-equiv="Content-Security-Policy" `+
				`content="trusted-types app-policy">`))

		reportOnly := covExchange("alice", "GET", 200, rawURL, `<html></html>`)
		reportOnly.ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Security-Policy-Report-Only", Present: true,
				Value: "require-trusted-types-for 'script'"},
		}
		exchanges = append(exchanges, reportOnly)
	}

	entries := Analyze(exchanges)
	// Verdict names in alphabetical order within a template.
	wantVerdicts := []string{VerdictAbsentOnHTML, VerdictEnforced,
		VerdictPolicyOnly, VerdictReportOnly}
	if len(entries) != len(paths)*len(wantVerdicts) {
		t.Fatalf("got %d entries, want %d: %+v",
			len(entries), len(paths)*len(wantVerdicts), entries)
	}
	for i, e := range entries {
		wantTemplate := "/" + paths[i/len(wantVerdicts)]
		wantVerdict := wantVerdicts[i%len(wantVerdicts)]
		if e.Loud || e.Method != "GET" || e.Template != wantTemplate ||
			e.Verdict != wantVerdict {
			t.Fatalf("entries[%d] = %s %s %s loud=%v, want GET %s %s quiet",
				i, e.Method, e.Template, e.Verdict, e.Loud,
				wantTemplate, wantVerdict)
		}
	}
}

// Empty directive segments (leading, doubled and trailing
// semicolons) are skipped, not treated as directives and
// not allowed to hide the real directives beside them.
func TestHardeningEmptyDirectiveSegments(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<meta http-equiv="Content-Security-Policy" content=";; `+
				`trusted-types app-policy ; ; `+
				`require-trusted-types-for 'script' ;">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictEnforced ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 || entries[0].Shapes[0] !=
		"meta:require-trusted-types-for+trusted-types:named" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}

	// A policy of nothing but separators shapes nothing:
	// with headers captured the page reads as absent.
	ex := page("https://app.example.test/settings", `<html></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Security-Policy", Present: true, Value: " ; ;; "},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Fatalf("separator-only entries = %+v", entries)
	}
}

// The root path and a matrix-parameter-only path both
// collapse to the "/" template and aggregate together.
func TestHardeningRootTemplateAggregation(t *testing.T) {
	absent := func(rawURL string) models.Exchange {
		ex := covExchange("alice", "GET", 200, rawURL, `<html></html>`)
		ex.ResponseHeaders = []models.HeaderRecord{}
		return ex
	}
	entries := Analyze([]models.Exchange{
		absent("https://app.example.test/"),
		absent("https://app.example.test/;jsessionid=abc"),
	})
	if len(entries) != 1 || entries[0].Template != "/" ||
		entries[0].Verdict != VerdictAbsentOnHTML || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, raw := range []string{
		"https://app.example.test/",
		"https://app.example.test/;jsessionid=abc",
		"https://app.example.test/;x=1;y=2",
	} {
		if got := templateOf(raw); got != "/" {
			t.Fatalf("templateOf(%q) = %q, want /", raw, got)
		}
	}
}
