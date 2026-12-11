package piileak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, respBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, ResponseBody: respBody}
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func TestSecretFieldLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/42", 200,
			`{"id": 42, "name": "Alice", "passwordHash": "abc", "apiKey": "xyz"}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictSecretField] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if !e.Loud {
			t.Fatalf("secret field must be loud: %+v", e)
		}
	}
	// Detail must carry the field name, never the value.
	for _, e := range entries {
		if strings.Contains(e.Detail(), "abc") || strings.Contains(e.Detail(), "xyz") {
			t.Fatalf("detail leaked a value: %s", e.Detail())
		}
	}
}

func TestPIIFieldQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/42", 200,
			`{"id": 42, "email": "alice@example.test", "phone_number": "+92-300-1234567"}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictPIIField] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("PII field is inventory, not loud: %+v", e)
		}
		if strings.Contains(e.Detail(), "alice@example.test") || strings.Contains(e.Detail(), "300-1234567") {
			t.Fatalf("detail leaked a value: %s", e.Detail())
		}
	}
}

func TestValueShapesUnderGenericFields(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Valid Visa test number (Luhn) under a generic field.
		ex("alice", "GET", "https://api.example.test/v1/orders/7", 200,
			`{"ref": "4111111111111111", "contact": "bob@example.test", "note": "123-45-6789"}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictPIIValue] || len(entries) != 3 {
		t.Fatalf("entries=%+v", entries)
	}
	loud := map[string]bool{}
	for _, e := range entries {
		loud[e.Shape] = e.Loud
	}
	if !loud["card"] || !loud["ssn"] {
		t.Fatalf("card/ssn shapes must be loud: %+v", entries)
	}
	if loud["email"] {
		t.Fatalf("email shape must be quiet: %+v", entries)
	}
}

func TestInvalidCardNotFlagged(t *testing.T) {
	// 16 digits failing Luhn, and a short digit string.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders/7", 200,
			`{"ref": "4111111111111112", "count": "12345"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestNestedFieldsAndArrays(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users", 200,
			`{"users": [{"email": "a@example.test"}, {"email": "b@example.test"}], "profile": {"address": "1 Main St"}}`),
	})
	seen := verdicts(entries)
	if !seen[VerdictPIIField] || len(entries) != 2 {
		t.Fatalf("nested fields must be found: %+v", entries)
	}
	// One entry per field: the two email values in one
	// exchange count as two hits (occurrences, not exchanges).
	for _, e := range entries {
		if e.Field == "email" && e.Hits != 2 {
			t.Fatalf("email hits count occurrences: %+v", e)
		}
	}
}

func TestNonJSONAndRefusedIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/42", 200, `not json`),
		ex("alice", "GET", "https://api.example.test/v1/users/42", 404,
			`{"email": "alice@example.test"}`),
		ex("alice", "GET", "https://api.example.test/v1/users/42", 200, ``),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestFieldNameNormalisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/42", 200,
			`{"password_hash": "x", "PASSWORD-HASH": "y", "EmailAddress": "a@example.test"}`),
	})
	// password_hash and PASSWORD-HASH normalise to the same
	// field key only if the recorded name matches; the two
	// spellings are distinct field names, both secret.
	seen := verdicts(entries)
	if !seen[VerdictSecretField] || !seen[VerdictPIIField] {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestTemplateFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111", 200,
			`{"email": "a@example.test"}`),
		ex("alice", "GET", "https://api.example.test/v1/users/22222222-2222-2222-2222-222222222222", 200,
			`{"email": "b@example.test"}`),
	})
	if len(entries) != 1 || !strings.Contains(entries[0].Template, "{id}") {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
}

func TestLuhn(t *testing.T) {
	if !luhnValid("4111111111111111") || !luhnValid("5500005555555559") {
		t.Fatal("known-valid card numbers must pass Luhn")
	}
	if luhnValid("4111111111111112") || luhnValid("1234567890123") {
		t.Fatal("invalid numbers must fail Luhn")
	}
}
