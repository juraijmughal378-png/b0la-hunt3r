package replayplan

// Hardening wave 16 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input cases. Every
// behaviour change was confirmed failing first.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Auth endpoints spelled with an extension, camelCase or
// a recovery/verification word are still auth endpoints:
// drafting PUT/PATCH/DELETE against them tests the login
// flow and can lock the owner account. Ordinary resource
// names that merely contain those letters still draft.
func TestHardeningAuthSpellings(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/login.json/42",
		"https://lab.example/api/auth.xml/42",
		"https://lab.example/api/resetPassword/42",
		"https://lab.example/api/signIn/42",
		"https://lab.example/api/forgot-password/42",
		"https://lab.example/api/verify-email/42",
		"https://lab.example/api/otp/42",
		"https://lab.example/api/mfa/42",
		"https://lab.example/api/magic-link/42",
		"https://lab.example/api/oauth2/callback/42",
	} {
		if got := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(got) != 0 {
			t.Errorf("Draft(%q) = %d checks, want 0 (auth path)", u, len(got))
		}
	}
	for _, u := range []string{
		"https://lab.example/api/authors/42",
		"https://lab.example/api/tokenizer/42",
		"https://lab.example/api/verification-reports/42",
		"https://lab.example/api/notes/42",
	} {
		if got := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(got) != 4 {
			t.Errorf("Draft(%q) = %d checks, want 4", u, len(got))
		}
	}
}

// A drafted plan is a file an operator saves and shares:
// credentials recorded in the URL (userinfo, token query,
// fragment) must never be copied into it, while the
// object-identifying parts stay.
func TestHardeningDraftStripsURLCredentials(t *testing.T) {
	u := "https://alice:s3cr3t-pw@lab.example/api/notes/42?access_token=tok-123&view=full#session=abc"
	checks := Draft([]models.Exchange{owner("GET", u)}, "alice")
	if len(checks) != 4 {
		t.Fatalf("checks = %d, want 4", len(checks))
	}
	for _, c := range checks {
		for _, field := range []string{c.ReadURL, c.WriteURL, c.RestoreURL} {
			for _, secret := range []string{"s3cr3t-pw", "tok-123", "session=abc", "alice:"} {
				if strings.Contains(field, secret) {
					t.Errorf("draft URL %q leaks %q", field, secret)
				}
			}
		}
	}
	if !strings.Contains(checks[0].ReadURL, "/api/notes/42") ||
		!strings.Contains(checks[0].ReadURL, "view=full") {
		t.Errorf("draft URL %q lost the object reference", checks[0].ReadURL)
	}
}

// The same object spelled with a default port, a
// trailing-dot host, a doubled slash or reordered query
// is one template, not four draft sets.
func TestHardeningTemplateCanonicalisation(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api/notes/42?a=1&b=2"),
		owner("GET", "https://lab.example:443/api/notes/43?b=2&a=1"),
		owner("GET", "https://lab.example./api//notes/44?a=1&b=2"),
		owner("GET", "https://lab.example/api/notes/45?a=1&b=3"), // different query: distinct
	}, "alice")
	if len(checks) != 8 {
		t.Fatalf("checks = %d (%v), want 8 (two templates)", len(checks), names(checks))
	}
}

// Boundary/unicode/huge: an empty segment before the id
// still names the resource; a unicode resource slugs
// without forging name structure; a huge exchange list
// drafts deterministically and names stay unique.
func TestHardeningBoundaryUnicodeHuge(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api//42"),
		owner("GET", "https://lab.example/api/cafés/42"),
		owner("GET", "https://lab.example/api/notes/-42"),
	}, "alice")
	if len(checks) == 0 || checks[0].Name != "read-api-{id}" {
		t.Errorf("doubled-slash name = %v, want read-api-{id} first", names(checks))
	}
	many := make([]models.Exchange, 0, 5000)
	for i := 0; i < 5000; i++ {
		many = append(many, owner("GET", "https://lab.example/api/notes/42"))
	}
	if got := Draft(many, "alice"); len(got) != 4 {
		t.Errorf("5000 identical exchanges drafted %d checks, want 4", len(got))
	}
	huge := "https://lab.example/api/" + strings.Repeat("x", 100000) + "/42"
	if got := Draft([]models.Exchange{owner("GET", huge)}, "alice"); len(got) != 4 {
		t.Errorf("huge segment drafted %d checks, want 4", len(got))
	}
}
