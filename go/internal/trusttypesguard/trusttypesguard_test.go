package trusttypesguard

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

func TestEnforcedQuietGoodMeta(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("require-trusted-types-for 'script'; trusted-types app-policy"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictEnforced ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Shapes[0] !=
		"meta:require-trusted-types-for+trusted-types:named" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "app-policy") {
		t.Fatalf("detail leaks policy name: %s", entries[0].Detail())
	}
}

func TestEnforcedFromHeaderShape(t *testing.T) {
	ex := page("https://app.example.test/dashboard", `<html><body>x</body></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true,
			CSP: &models.CSPShape{TrustedTypes: true}},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictEnforced ||
		entries[0].Shapes[0] != "header:require-trusted-types-for" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestWildcardLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("require-trusted-types-for 'script'; trusted-types *"),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Enforcement still stands beside the wildcard.
	if e, ok := by[VerdictEnforced]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud {
		t.Fatalf("loud must sort first: %+v", entries)
	}
}

func TestAbsentOnHTMLQuiet(t *testing.T) {
	ex := page("https://app.example.test/dashboard", `<html><body>x</body></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true,
			CSP: &models.CSPShape{ScriptSrcSet: true}},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Headers not captured: unjudgeable, not absent.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", `<html><body>x</body></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
		t.Fatalf("entries = %+v", entries)
	}
	// Non-HTML: silent.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/api", `{"ok":true}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPolicyOnlyAndReportOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("trusted-types app-policy 'allow-duplicates'"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPolicyOnly ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	ex := page("https://app.example.test/dashboard", `<html><body>x</body></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-security-policy-report-only", Present: true,
			CSP: &models.CSPShape{TrustedTypes: true}},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictReportOnly ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		metaPage("trusted-types *"),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/dashboard",
			ResponseBody: `<meta http-equiv="Content-Security-Policy" ` +
				`content="trusted-types *">`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictWildcardPolicy, VerdictEnforced, VerdictReportOnly,
		VerdictPolicyOnly, VerdictAbsentOnHTML, VerdictUnjudgeable,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"meta:trusted-types:wildcard"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/dash"); got != "/users/{id}/dash" {
		t.Fatalf("templateOf = %q", got)
	}
}
