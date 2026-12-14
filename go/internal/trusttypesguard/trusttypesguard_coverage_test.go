package trusttypesguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covMeta = `<meta http-equiv="Content-Security-Policy" ` +
	`content="trusted-types *">`

func TestCoverageStatusFilterAndAggregation(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/dashboard", covMeta))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/dashboard", covMeta),
		covExchange("alice", " get ", 201, "https://app.example.test/dashboard", covMeta),
		covExchange("alice", "GET", 201, "https://app.example.test/dashboard", covMeta),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Method != "GET" || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if !reflect.DeepEqual(entries[0].Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(entries[0].Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEmptyMalformedOversize(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page("https://app.example.test/dashboard", "")},
		"relative URL": {page("/dashboard", covMeta)},
		"bad URL":      {page("https://exa mple.test/dashboard", covMeta)},
		"json no html": {page("https://app.example.test/api", `{"x":1}`)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
	late := strings.Repeat("x", maxBodyScan) + covMeta
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", late),
	})
	for _, e := range entries {
		if e.Verdict == VerdictWildcardPolicy {
			t.Fatalf("late meta judged: %+v", entries)
		}
	}
}

func TestCoverageDirectiveShapes(t *testing.T) {
	cases := []struct {
		policy  string
		verdict string
		shape   string
		loud    bool
	}{
		{"require-trusted-types-for 'script'; trusted-types 'none'",
			VerdictEnforced,
			"meta:require-trusted-types-for+trusted-types:none", false},
		{"require-trusted-types-for 'script'",
			VerdictEnforced, "meta:require-trusted-types-for", false},
		{"trusted-types 'none'", VerdictPolicyOnly,
			"meta:trusted-types:none", false},
		{"trusted-types", VerdictPolicyOnly,
			"meta:trusted-types:empty", false},
		{"trusted-types 'allow-duplicates'", VerdictPolicyOnly,
			"meta:trusted-types:empty", false},
		{"TRUSTED-TYPES *", VerdictWildcardPolicy,
			"meta:trusted-types:wildcard", true},
		// First occurrence wins: later wildcard ignored.
		{"trusted-types app-policy; trusted-types *", VerdictPolicyOnly,
			"meta:trusted-types:named", false},
		// Wildcard beside names still wildcard.
		{"trusted-types app-policy *", VerdictWildcardPolicy,
			"meta:trusted-types:wildcard", true},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{metaPage(tc.policy)})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%q: entries = %+v", tc.policy, entries)
		}
	}
	// require without 'script' is not enforcement: absent.
	ex := metaPage("require-trusted-types-for 'style'")
	ex.ResponseHeaders = []models.HeaderRecord{}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageHeaderShapes(t *testing.T) {
	// Unredacted header value: wildcard judged.
	ex := page("https://app.example.test/dashboard", `<html></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-security-policy", Present: true,
			Value: "require-trusted-types-for 'script'; trusted-types *"},
	}
	entries := Analyze([]models.Exchange{ex})
	by := verdicts(entries)
	if e, ok := by[VerdictWildcardPolicy]; !ok || !e.Loud ||
		e.Shapes[0] != "header:trusted-types:wildcard" {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictEnforced]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	// Unredacted report-only value downgrades enforcement.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-security-policy-report-only", Present: true,
			Value: "require-trusted-types-for 'script'"},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictReportOnly {
		t.Fatalf("entries = %+v", entries)
	}
	// Shape without TrustedTypes + captured headers: absent.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true,
			CSP: &models.CSPShape{ScriptSrcSet: true}},
		{Name: "x-other", Present: false},
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Fatalf("entries = %+v", entries)
	}
	// Content-Type says JSON: absent verdict does not fire.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstMethodTemplate(t *testing.T) {
	absent := covExchange("alice", "POST", 200,
		"https://app.example.test/zeta", `<html></html>`)
	absent.ResponseHeaders = []models.HeaderRecord{}
	absentGET := covExchange("alice", "GET", 200,
		"https://app.example.test/zeta", `<html></html>`)
	absentGET.ResponseHeaders = []models.HeaderRecord{}
	entries := Analyze([]models.Exchange{
		absent, absentGET,
		covExchange("alice", "GET", 200, "https://app.example.test/alpha", covMeta),
	})
	if len(entries) != 3 || !entries[0].Loud ||
		entries[0].Template != "/alpha" ||
		entries[1].Method != "GET" || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                       "/",
		"https://app.example.test":               "/",
		"://bad-url":                             "/",
		"https://app.example.test/dash;x":        "/dash",
		"https://app.example.test/users/42/dash": "/users/{id}/dash",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/dash": "/users/{id}/dash",
		"https://app.example.test/users/507f1f77bcf86cd799439011/dash":             "/users/{id}/dash",
		"https://app.example.test/users/gggggggggggggggggggggggg/dash":             "/users/gggggggggggggggggggggggg/dash",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") ||
		isIDShaped("") || isIDShaped("12a") {
		t.Fatalf("id-shape edge mismatch")
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "unjudgeable") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageDirectHelpers(t *testing.T) {
	if got := templateOf("https://app.example.test/;jsessionid=abc/dash"); got != "/dash" {
		t.Fatalf("templateOf matrix = %q", got)
	}
	// Meta tag without content, headers captured: absent.
	ex := page("https://app.example.test/dashboard",
		`<html><meta http-equiv="Content-Security-Policy"></html>`)
	ex.ResponseHeaders = []models.HeaderRecord{}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Fatalf("entries = %+v", entries)
	}
	// Single-quoted meta content.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<meta http-equiv='Content-Security-Policy' content='trusted-types *'>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictWildcardPolicy {
		t.Fatalf("entries = %+v", entries)
	}
}
