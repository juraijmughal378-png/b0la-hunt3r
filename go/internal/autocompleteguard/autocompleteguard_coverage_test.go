package autocompleteguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const covURL = "https://app.example.test/pay"
const covBody = `<form method="get" action="/pay"><input name="ssn"></form>`
const covVerdict = VerdictSensitiveViaGet

func covWrap(in []models.Exchange) []models.Exchange { return in }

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
	if entries := Analyze(covWrap([]models.Exchange{
		covExchange("alice", "GET", 200, covURL, late),
	})); len(entries) != 0 {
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

func TestCoverageFieldTokenAndClasses(t *testing.T) {
	cases := map[string]string{
		"": "", "on": "on", "off": "off",
		"section-blue shipping cc-number": "cc-number",
		"billing cc-csc":                  "cc-csc",
		"home tel":                        "tel",
		"section-x":                       "",
	}
	for in, want := range cases {
		if got := fieldToken(in); got != want {
			t.Fatalf("fieldToken(%q) = %q, want %q", in, got, want)
		}
	}
	if tokenClassOf("payment-card", "cc-number", true) != "proper" ||
		tokenClassOf("national-id", "off", true) != "off" ||
		tokenClassOf("bank", "", false) != "missing" ||
		tokenClassOf("bank", "email", true) != "generic" ||
		tokenClassOf("bank", "weird", true) != "other" {
		t.Fatalf("tokenClassOf mismatch")
	}
}

func TestCoverageFormInheritanceAndDialog(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Form-level autocomplete=off inherited by the field.
		page("https://app.example.test/a",
			`<form method="post" autocomplete="off"><input name="ssn"></form>`),
		// Dialog forms are not submitted: ignored.
		page("https://app.example.test/b",
			`<form method="dialog"><input name="ssn"></form>`),
		// Outside any form: autocomplete judged alone.
		page("https://app.example.test/a",
			`<input name="card_number" autocomplete="cc-number">`),
		// data-autocomplete must not match autocomplete.
		page("https://app.example.test/a",
			`<form method="post"><input name="ssn" data-autocomplete="off"></form>`),
	})
	by := verdicts(entries)
	if e := by[VerdictProperAutocomplete]; e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictGenericAutocomplete]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageCategories(t *testing.T) {
	for body, want := range map[string]string{
		`<input name="passport_number">`:              "national-id",
		`<input id="routing-number">`:                 "bank",
		`<input name="verification_code">`:            "one-time-code",
		`<input name="cc_exp" autocomplete="cc-exp">`: "payment-card",
		`<input name="nickname">`:                     "",
	} {
		token, _ := attrValue(body, "autocomplete")
		if got := categoryOf(body, fieldToken(token)); got != want {
			t.Fatalf("categoryOf(%s) = %q, want %q", body, got, want)
		}
	}
}
