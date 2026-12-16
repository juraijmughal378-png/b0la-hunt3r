package documentdomain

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

const covAssign = `<script>document.domain = "example.test";</script>`

func TestCoverageStatusFilterAndAggregation(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/dashboard", covAssign))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/dashboard", covAssign),
		covExchange("alice", " get ", 201, "https://app.example.test/dashboard", covAssign),
		covExchange("alice", "GET", 201, "https://app.example.test/dashboard", covAssign),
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
		"relative URL": {page("/dashboard", covAssign)},
		"bad URL":      {page("https://exa mple.test/dashboard", covAssign)},
		"no document":  {page("https://app.example.test/dashboard", `<p>hi</p>`)},
		"domain only":  {page("https://app.example.test/dashboard", `domain = "x"`)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
	late := strings.Repeat("x", maxBodyScan) + covAssign
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
}

func TestCoverageClassifySuffix(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
		shape   string
		loud    bool
	}{
		{`document.domain="x"`, VerdictAssignment, "assignment:literal", true},
		{"document.domain = `x`", VerdictAssignment, "assignment:literal", true},
		{`document.domain = compute()`, VerdictAssignment, "assignment:expression", true},
		{`document.domain += ".test"`, VerdictAssignment, "assignment:literal", true},
		{`document.dom\u0061in = "x"`, VerdictAssignment, "assignment:literal", true},
		{`document["domain"] = "x"`, VerdictAssignment, "assignment:literal", true},
		{`document.domain == "x"`, VerdictRead, "read:comparison", false},
		{`document.domain != "x"`, VerdictRead, "read:comparison", false},
		{`document.domain <= "x"`, VerdictRead, "read:comparison", false},
		{`document.domain >= "x"`, VerdictRead, "read:comparison", false},
		{`document.domain`, VerdictRead, "read:plain", false},
		{`x = document.domain.length`, VerdictRead, "read:plain", false},
		{`document.domain.toUpperCase()`, VerdictRead, "read:plain", false},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/dashboard", tc.body),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%q: entries = %+v", tc.body, entries)
		}
	}
	// Assignment and read on one page: loud sorts first.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`var d = document.domain; document.domain = "example.test";`),
	})
	if len(entries) != 2 || !entries[0].Loud ||
		entries[0].Verdict != VerdictAssignment {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortMethodTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/zeta", covAssign),
		covExchange("alice", "GET", 200, "https://app.example.test/zeta", covAssign),
		covExchange("alice", "GET", 200, "https://app.example.test/alpha",
			`var d = document.domain;`),
	})
	if len(entries) != 3 || entries[0].Method != "GET" ||
		entries[0].Template != "/zeta" || entries[1].Method != "POST" ||
		entries[2].Loud {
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
	if d := (Entry{}).Detail(); !strings.Contains(d, "reads document.domain") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageDirectHelpers(t *testing.T) {
	if got := templateOf("https://app.example.test/;jsessionid=abc/dash"); got != "/dash" {
		t.Fatalf("templateOf matrix = %q", got)
	}
	if v, loud, shape := classifySuffix(" => x"); v != VerdictRead || loud ||
		shape != "read:plain" {
		t.Fatalf("arrow suffix = %s %v %s", v, loud, shape)
	}
	if rhsKind("") != "expression" || rhsKind(" 'x'") != "literal" {
		t.Fatalf("rhsKind edge mismatch")
	}
}
