package piileak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-7 review (2026-12-26): disguised field/value
// spellings must judge like the plain ones, identity
// twins aggregate, and hand-built Detail must not
// inflate counts or print a value-shaped field name.

func TestReviewDisguisedSecretField(t *testing.T) {
	for _, body := range []string{
		`{"𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝": "hunter2secret"}`,
		"{\"pass\u0301word\": \"hunter2secret\"}",
		`{"ⓟassword": "hunter2secret"}`,
		`{"ᴘassword": "hunter2secret"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/users/42", 200, body),
		})
		if !verdicts(entries)[VerdictSecretField] {
			t.Fatalf("body %s evaded secret-field verdict: %+v", body, entries)
		}
		for _, e := range entries {
			if strings.Contains(e.Detail(), "hunter2") {
				t.Fatalf("detail leaked value: %s", e.Detail())
			}
		}
	}
	// Positive control: metadata about a password stays quiet.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/42", 200,
			`{"passwordChangedAt": "2026-12-01"}`),
	})
	if verdicts(entries)[VerdictSecretField] {
		t.Fatalf("metadata field went loud: %+v", entries)
	}
}

func TestReviewDisguisedValueShapes(t *testing.T) {
	// Math-bold digits are still a card / SSN shape.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x", 200,
			`{"note": "𝟒𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏𝟏"}`),
		ex("alice", "GET", "https://api.example.test/v1/y", 200,
			`{"note": "𝟏𝟐𝟑-𝟒𝟓-𝟔𝟕𝟖𝟗"}`),
	})
	shapes := map[string]bool{}
	for _, e := range entries {
		shapes[e.Shape] = true
	}
	if !shapes["card"] || !shapes["ssn"] {
		t.Fatalf("math-digit shapes evaded: %+v", entries)
	}
}

func TestReviewIdentityTwinAndTemplateIDs(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/usr_41", 200,
			`{"email": "a@example.test"}`),
		ex("ᴀlice", "GET", "https://api.example.test/users/usr_42", 200,
			`{"email": "b@example.test"}`),
		ex("alice extra", "GET", "https://api.example.test/users/usr_43", 200,
			`{"email": "c@example.test"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries split: %+v", entries)
	}
	if strings.Contains(entries[0].Template, "usr_4") {
		t.Fatalf("template leaked ID segment: %s", entries[0].Template)
	}
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("identities = %v, want one alice", entries[0].Identities)
	}
	if entries[0].Hits != 3 {
		t.Fatalf("hits = %d, want 3", entries[0].Hits)
	}
}

func TestReviewDetailHandBuiltHonesty(t *testing.T) {
	// Duplicate identities/statuses and negative hits must
	// not inflate a hand-built Detail; a value glued to a
	// schema name must not print.
	e := Entry{
		Verdict: VerdictSecretField, Field: "password_hunter2",
		Hits: -3, Identities: []string{"alice", "alice", "ᴀlice"},
		Statuses: []int{200, 200, 999, -1},
	}
	d := e.Detail()
	if strings.Contains(d, "hunter2") {
		t.Fatalf("detail printed glued value: %q", d)
	}
	if strings.Contains(d, "-3") || strings.Contains(d, "999") {
		t.Fatalf("detail inflated counts/statuses: %q", d)
	}
	if strings.Count(d, "alice") != 1 {
		t.Fatalf("detail duplicated identity: %q", d)
	}
	// Positive control: a genuine entry still renders.
	e = Entry{Verdict: VerdictSecretField, Field: "passwordHash",
		Hits: 2, Identities: []string{"alice"}, Statuses: []int{200}}
	if d = e.Detail(); !strings.Contains(d, "passwordHash") ||
		!strings.Contains(d, "2 hit(s)") {
		t.Fatalf("genuine detail broken: %q", d)
	}
}
