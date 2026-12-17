package piileak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the walker edges and the value-shape
// branches the main tests do not reach.

func TestWalkTopLevelShapes(t *testing.T) {
	// A top-level string body: the walker visits it with
	// no field name, so an email-shaped top-level value
	// still flags as a value shape.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/contact", 200, `"bob@example.test"`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPIIValue || entries[0].Shape != "email" {
		t.Fatalf("entries=%+v", entries)
	}
	// A top-level array of strings: values inherit the
	// (empty) field name and are shape-checked.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/contacts", 200, `["4111111111111111"]`),
	})
	if len(entries) != 1 || entries[0].Shape != "card" || !entries[0].Loud {
		t.Fatalf("entries=%+v", entries)
	}
	// A top-level number or boolean: nothing to walk.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/count", 200, `42`),
		ex("alice", "GET", "https://api.example.test/v1/flag", 200, `true`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestWalkArrayOfStringsUnderNamedField(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users", 200,
			`{"contacts": ["a@example.test", "b@example.test"], "tags": ["x", "y"]}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPIIValue || entries[0].Shape != "email" {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Hits != 2 {
		t.Fatalf("hits=%d, want 2", entries[0].Hits)
	}
}

func TestValueShapeIBAN(t *testing.T) {
	// GB IBAN with a valid mod-97 checksum (wave 48:
	// shape-only IBANs with a bad checksum stay quiet).
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/payments/1", 200,
			`{"ref": "GB29NWBK60161331926819"}`),
	})
	if len(entries) != 1 || entries[0].Shape != "iban" || !entries[0].Loud {
		t.Fatalf("entries=%+v", entries)
	}
	if !strings.Contains(entries[0].Detail(), "iban-shaped") {
		t.Fatalf("detail: %s", entries[0].Detail())
	}
}

func TestIsPhoneNumberEdges(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"03001234567", true},       // 11 digits, no plus
		{"+92 300 1234567", true},   // plus, spaces
		{"12345", false},            // too few digits
		{"1234567890123456", false}, // too many digits
		{"abc-def-ghij", false},     // not digits at all
		{"0300-1234567", true},      // dashes
		{"(0300) 1234567", true},    // parentheses
		{"", false},                 // empty
	}
	for _, c := range cases {
		if got := isPhoneNumber(c.value); got != c.want {
			t.Errorf("isPhoneNumber(%q) = %v, want %v", c.value, got, c.want)
		}
	}
}

func TestIsCardNumberEdges(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"4111 1111 1111 1111", true},   // spaces, valid Luhn
		{"4111-1111-1111-1111", true},   // dashes, valid Luhn
		{"411111111111", false},         // 12 digits: too short
		{"41111111111111111111", false}, // 20 digits: too long
		{"4111a11111111111", false},     // letter inside
		{"", false},
	}
	for _, c := range cases {
		if got := isCardNumber(c.value); got != c.want {
			t.Errorf("isCardNumber(%q) = %v, want %v", c.value, got, c.want)
		}
	}
}

func TestDetailValueVerdict(t *testing.T) {
	e := Entry{Template: "/x", Method: "GET", Verdict: VerdictPIIValue, Shape: "ssn", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "ssn-shaped") {
		t.Fatalf("detail: %s", e.Detail())
	}
	e.Verdict = "nope"
	if !strings.Contains(e.Detail(), "1 hit(s)") {
		t.Fatalf("fallback detail: %s", e.Detail())
	}
}

func TestDeepNestingCap(t *testing.T) {
	// Nesting deeper than the walk cap still terminates
	// and still finds the field at the top levels.
	deep := `{"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": {"j": {"email": "x@y.zz"}}}}}}}}}}`
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/deep", 200, deep),
	})
	// The email sits at depth 10, past the cap of 8: it
	// must NOT be reported (the cap is the contract).
	if len(entries) != 0 {
		t.Fatalf("deep field past the cap must not flag: %+v", entries)
	}
}
