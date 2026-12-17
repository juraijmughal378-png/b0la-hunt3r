package replayplan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 29: write checks were drafted for ftp/file/ws/
// javascript URLs — un-runnable, out-of-scope targets in
// a plan file. Only http/https and relative recordings
// draft.
func TestWave29NonHTTPSchemesNotDrafted(t *testing.T) {
	for _, u := range []string{
		"ftp://lab.example/api/notes/42",
		"file://lab.example/api/notes/42",
		"ws://lab.example/api/notes/42",
		"javascript://lab.example/api/notes/42",
		"data://lab.example/api/notes/42",
	} {
		if got := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(got) != 0 {
			t.Errorf("Draft(%q) = %d checks, want 0", u, len(got))
		}
	}
	for _, u := range []string{
		"http://lab.example/api/notes/42",
		"https://lab.example/api/notes/42",
		"/api/notes/42",
	} {
		if got := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(got) != 4 {
			t.Errorf("Draft(%q) = %d checks, want 4", u, len(got))
		}
	}
}

// Semicolon-separated and pwd/code/csrf-spelled query
// credentials leaked verbatim into drafted plans.
func TestWave29SensitiveQuerySpellingsStripped(t *testing.T) {
	u := "https://lab.example/api/notes/42?view=full;token=SECRET29a" +
		"&pwd=SECRET29b&code=SECRET29c&csrf=SECRET29d&pass=SECRET29e" +
		"&passcode=SECRET29f&accesstoken=SECRET29g&%zz=SECRET29h"
	checks := Draft([]models.Exchange{owner("GET", u)}, "alice")
	if len(checks) != 4 {
		t.Fatalf("checks = %d, want 4", len(checks))
	}
	for _, c := range checks {
		for _, field := range []string{c.ReadURL, c.WriteURL, c.RestoreURL} {
			if strings.Contains(field, "SECRET29") {
				t.Errorf("draft URL %q leaks a credential", field)
			}
		}
	}
	if !strings.Contains(checks[0].ReadURL, "view=full") {
		t.Errorf("draft URL %q lost the ordinary query", checks[0].ReadURL)
	}
}

// Session/2FA/CSRF endpoints are auth surface: drafting
// DELETE against them logs the owner out or burns the
// flow, it does not test object ownership. Plural
// resource collections still draft.
func TestWave29AuthSurfaceSegments(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/session/42",
		"https://lab.example/api/2fa/42",
		"https://lab.example/api/two-factor/42",
		"https://lab.example/api/csrf/42",
		"https://lab.example/api/webauthn/42",
		"https://lab.example/api/passkey/42",
	} {
		if got := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(got) != 0 {
			t.Errorf("Draft(%q) = %d checks, want 0", u, len(got))
		}
	}
	for _, u := range []string{
		"https://lab.example/api/sessions/42",
		"https://lab.example/api/authors/42",
	} {
		if got := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(got) != 4 {
			t.Errorf("Draft(%q) = %d checks, want 4", u, len(got))
		}
	}
}

// "[::1]:80" vs "[::1]" and "host.:8443" vs "host:8443"
// are one template, not two draft sets.
func TestWave29CanonicalHostDedupe(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "http://[::1]:80/api/notes/42"),
		owner("GET", "http://[::1]/api/notes/43"),
		owner("GET", "https://lab.example.:8443/api/notes/42"),
		owner("GET", "https://lab.example:8443/api/notes/43"),
		owner("GET", "https://lab.example:0443/api/docs/7"),
		owner("GET", "https://lab.example/api/docs/8"),
	}, "alice")
	if len(checks) != 12 {
		t.Fatalf("checks = %d (%v), want 12 (three templates)", len(checks), names(checks))
	}
}

func TestWave29DeterministicUnicodeAndEmpty(t *testing.T) {
	exchanges := []models.Exchange{
		owner("GET", "https://lab.example/api/caf\u00e9s/42"),
		owner("GET", "https://lab.example/api/notes/"+strings.Repeat("9", 5000)),
		{IdentityLabel: "alice ", Method: "GET", URL: "https://lab.example/api/docs/7"},
	}
	first, second := Draft(exchanges, "alice"), Draft(exchanges, "alice")
	if !reflect.DeepEqual(first, second) {
		t.Fatal("Draft is not deterministic")
	}
	if len(first) != 8 {
		t.Fatalf("checks = %d (%v), want 8 (padded owner label must not match)", len(first), names(first))
	}
	seen := map[string]bool{}
	for _, c := range first {
		if seen[c.Name] || strings.ContainsAny(c.Name, "\n\r") {
			t.Errorf("bad or duplicate check name %q", c.Name)
		}
		seen[c.Name] = true
	}
	if got := Draft(nil, "alice"); len(got) != 0 {
		t.Errorf("nil exchanges drafted %d checks", len(got))
	}
}
