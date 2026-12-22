package reportlint

import (
	"strings"
	"testing"
)

// Regression tests for the 2026-12-22 security/correctness
// review. Fixtures are built by concatenation so no literal
// secret shape ships in source.

func TestReviewPlaceholderMatchNotEchoed(t *testing.T) {
	fake := "gh" + "p_" + strings.Repeat("aB3", 12)
	for _, body := range []string{
		"[insert " + fake + "]",
		"{{ " + fake + " }}",
		"<insert " + fake + ">",
	} {
		r := Lint(Document{Title: "T", Body: body})
		if !r.HasCode(CodePlaceholderText) {
			t.Fatalf("placeholder in %q not flagged: %+v", body, r.Issues)
		}
		for _, is := range r.Issues {
			if strings.Contains(is.Message, fake) {
				t.Fatalf("placeholder message echoes secret: %q", is.Message)
			}
		}
	}
}

func TestReviewFieldValuesNotEchoed(t *testing.T) {
	fake := "gh" + "p_" + strings.Repeat("aB3", 12)
	r := Lint(Document{
		Title:   "T",
		Summary: SummaryClaim{BySeverity: map[string]int{fake: 1}},
		Findings: []Finding{{
			ID: "F1", Class: fake, Action: fake,
			Verdict: fake, Severity: fake,
			Endpoint: "x?token=" + fake,
		}},
	})
	secretLocations := 0
	for _, is := range r.Issues {
		if strings.Contains(is.Message, fake) {
			t.Fatalf("issue message echoes field value: %s %q", is.Code, is.Message)
		}
		if is.Code == CodeSecretShaped {
			secretLocations++
		}
	}
	// class, action and endpoint are scanned locations.
	if secretLocations < 3 {
		t.Fatalf("secret in class/action/endpoint not all flagged: %+v", r.Issues)
	}
}
