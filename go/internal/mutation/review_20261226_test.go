package mutation

// Review 2026-12-26 adversarial pins: credential values
// in path context and under passcode/code/card field
// names never swap; new destructive action/tunnel
// spellings carry destructive labelling in Mutate,
// ValidatePlanEntry and shape plans; a credential query
// never plans AutoSafe; long parameter names (possible
// secrets) are not echoed into descriptions.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261226CredentialPathContext(t *testing.T) {
	for _, rawURL := range []string{
		"https://lab.test/reset-password/42",
		"https://lab.test/auth/token/42",
		"https://lab.test/session/42",
		"https://lab.test/magic-link/42",
		"https://lab.test/notes/token-42",
	} {
		if ms := Mutate(models.Exchange{Method: "GET", URL: rawURL}, "42", "99"); len(ms) != 0 {
			t.Errorf("%s: credential path value swapped: %+v", rawURL, ms)
		}
		if _, changed := SwapIDs(rawURL, "42", "99"); changed {
			t.Errorf("%s: SwapIDs swapped credential path value", rawURL)
		}
	}
	// Ordinary object paths still swap.
	for _, rawURL := range []string{
		"https://lab.test/notes/42",
		"https://lab.test/users/42/notes",
		"https://lab.test/api-keys/42",
	} {
		if ms := Mutate(models.Exchange{Method: "GET", URL: rawURL}, "42", "99"); len(ms) != 1 {
			t.Errorf("%s: object path no longer swaps: %+v", rawURL, ms)
		}
	}
}

func TestReview20261226CredentialFieldNames(t *testing.T) {
	ex := models.Exchange{Method: "GET",
		URL: "https://lab.test/notes?passcode=42&verification_code=42&auth_code=42&recovery_code=42&card_number=42&iban=42&id=42"}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 1 || !strings.Contains(ms[0].URL, "id=99") ||
		!strings.Contains(ms[0].URL, "passcode=42") ||
		!strings.Contains(ms[0].URL, "card_number=42") {
		t.Fatalf("credential field swap: %+v", ms)
	}
	ex = models.Exchange{Method: "POST", URL: "https://lab.test/notes",
		RequestBody: `{"passcode":"42","security_code":"42","passport_number":"42","id":"42"}`}
	ms = Mutate(ex, "42", "99")
	if len(ms) != 1 || !strings.Contains(ms[0].Body, `"id":"99"`) ||
		!strings.Contains(ms[0].Body, `"passcode":"42"`) {
		t.Fatalf("json credential field swap: %+v", ms)
	}
}

func TestReview20261226DestructiveLabelling(t *testing.T) {
	destructive := []models.Exchange{
		{Method: "GET", URL: "https://lab.test/users/42/promote"},
		{Method: "GET", URL: "https://lab.test/users/42/impersonate"},
		{Method: "GET", URL: "https://lab.test/notes/42?http_method_override=DELETE"},
		{Method: "GET", URL: "https://lab.test/notes/42?x_http_method_override=DELETE"},
		{Method: "POST", URL: "https://lab.test/notes/42",
			RequestBody: `{"http_method_override":"DELETE"}`},
	}
	for _, ex := range destructive {
		ms := Mutate(ex, "42", "99")
		if len(ms) == 0 {
			t.Fatalf("%s %s: no mutation", ex.Method, ex.URL)
		}
		for _, m := range ms {
			if m.SafetyClass != SafetyDestructive || !m.RequiresAllowWrites ||
				m.OracleJudge != JudgeWrite {
				t.Errorf("%s %s unlabelled destructive: %+v", ex.Method, ex.URL, m)
			}
		}
	}
	for _, rawURL := range []string{
		"https://lab.test/users/42/promote",
		"https://lab.test/notes/42?http_method_override=DELETE",
	} {
		e := PlanEntry{Kind: "x", Method: "GET", URL: rawURL,
			SafetyClass: SafetySafe, OracleJudge: JudgeRead}
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("safe-labelled %s validated clean", rawURL)
		}
	}
	// Shape plan over a promote path / credential query
	// never plans read-only AutoSafe.
	for _, path := range []string{
		"/users/42/promote",
		"/notes/42?access_token=sekritvalue",
		"/notes/42?http_method_override=DELETE",
	} {
		plan := PlanShapeMutations(RequestShape{
			Method: "POST", Path: path, Allowlisted: true,
			ContentType: "application/json", BodyKind: BodyJSON,
		}, ShapePlanOptions{})
		if len(plan.Entries) == 0 {
			t.Fatalf("%s: no entries", path)
		}
		for _, e := range plan.Entries {
			if e.AutoSafe || e.Safety == ShapeReadOnly || !e.OperatorGate {
				t.Errorf("%s entry auto-safe/read-only: %+v", path, e)
			}
			if err := ValidateShapePlanEntry(e); err != nil {
				t.Errorf("%s entry invalid: %v (%+v)", path, err, e)
			}
		}
	}
	// Plain read stays safe.
	ms := Mutate(models.Exchange{Method: "GET",
		URL: "https://lab.test/notes/42"}, "42", "99")
	if len(ms) != 1 || ms[0].SafetyClass != SafetySafe {
		t.Fatalf("plain read mislabelled: %+v", ms)
	}
}

func TestReview20261226DescriptionRedactsLongNames(t *testing.T) {
	secretName := strings.Repeat("a1b2c3d4", 8) // 64 chars, secret-shaped
	ex := models.Exchange{Method: "GET",
		URL: "https://lab.test/notes?" + secretName + "=42"}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 1 {
		t.Fatalf("mutations = %+v, want 1", ms)
	}
	if strings.Contains(ms[0].Description, secretName) {
		t.Fatalf("description echoes long parameter name: %q", ms[0].Description)
	}
	// Ordinary names still named.
	ex.URL = "https://lab.test/notes?note_id=42"
	ms = Mutate(ex, "42", "99")
	if len(ms) != 1 || !strings.Contains(ms[0].Description, "note_id") {
		t.Fatalf("ordinary description lost: %+v", ms)
	}
}
