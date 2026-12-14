package cspreportguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func metaPage(policy string) models.Exchange {
	return page("https://app.example.test/dashboard",
		`<html><head><meta http-equiv="Content-Security-Policy" content="`+
			policy+`"></head><body>x</body></html>`)
}

func TestHTTPEndpointLoudMeta(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("default-src 'self'; report-uri http://reports.example.net/csp"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPEndpoint ||
		!entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Shapes[0] != "meta:report-uri:http-cross-origin" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "reports.example.net") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

func TestCrossAndSameOriginQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("report-uri https://reports.example.net/csp"),
		page("https://app.example.test/settings",
			`<meta http-equiv="Content-Security-Policy" content="report-uri https://app.example.test/csp-report">`),
		page("https://app.example.test/profile",
			`<meta http-equiv="Content-Security-Policy" content="report-uri /csp-report">`),
	})
	hits := map[string]int{}
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("entries = %+v", entries)
		}
		hits[e.Verdict] += e.Hits
	}
	if hits[VerdictCrossOriginEndpoint] != 1 ||
		hits[VerdictSameOriginEndpoint] != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestReportToGroupAndReportingHeaderPresence(t *testing.T) {
	ex := metaPage("default-src 'self'; report-to csp-endpoint")
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "reporting-endpoints", Present: true},
	}
	entries := Analyze([]models.Exchange{ex})
	by := verdicts(entries)
	if e, ok := by[VerdictReportToGroup]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictReportingHeaderPresent]; !ok || e.Loud ||
		e.Shapes[0] != "header:reporting-endpoints:present-redacted" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(by[VerdictReportToGroup].Detail(), "csp-endpoint") &&
		!strings.Contains(by[VerdictReportToGroup].Detail(), "report-to group") {
		t.Fatalf("detail = %s", by[VerdictReportToGroup].Detail())
	}
}

func TestCSPHeaderShapeUnjudgeable(t *testing.T) {
	// Real recording: CSP shape present, no report fields.
	ex := page("https://app.example.test/dashboard",
		`<html><body>x</body></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true,
			CSP: &models.CSPShape{ScriptSrcSet: true}},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNoCSPNoEntry(t *testing.T) {
	ex := page("https://app.example.test/dashboard",
		`<html><body>x</body></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	// JSON API, headers not captured: also silent.
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/api", `{"ok":true}`),
	}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("report-uri http://reports.example.net/csp"),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/dashboard",
			ResponseBody: `<meta http-equiv="Content-Security-Policy" ` +
				`content="report-uri http://reports.example.net/csp">`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPEndpoint, VerdictCrossOriginEndpoint,
		VerdictSameOriginEndpoint, VerdictOtherSchemeEndpoint,
		VerdictReportToGroup, VerdictReportingHeaderPresent,
		VerdictUnjudgeable,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"meta:report-uri:http-cross-origin"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/dash"); got != "/users/{id}/dash" {
		t.Fatalf("templateOf = %q", got)
	}
}
