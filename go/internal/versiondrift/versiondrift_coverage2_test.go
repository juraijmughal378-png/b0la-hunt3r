package versiondrift

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were familyOf's unparseable-URL
// guard, Detail's no-asymmetry sentence, and the
// sort's template tiebreak.
func TestFamilyOfUnparseable(t *testing.T) {
	template, variant := familyOf("http://[::1")
	if template != "/" || variant != VariantUnversioned {
		t.Fatalf("unparseable = (%q, %q)", template, variant)
	}
	if template, variant := familyOf("https://api.example.test/v1/users/42"); template != "/users/{id}" || variant != "v1" {
		t.Fatalf("v1 = (%q, %q)", template, variant)
	}
}

func TestDetailNoAsymmetry(t *testing.T) {
	// Two variants, both refusing: no asymmetry, so
	// Detail takes its second sentence.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users/1", 403),
		ex("alice", "GET", "https://api.example.test/v2/users/1", 403),
	}))
	if f.Verdict == VerdictAsymmetry {
		t.Fatalf("all-refusing family must not be an asymmetry: %+v", f)
	}
	if got := f.Detail(); !strings.Contains(got, "no refusal asymmetry") {
		t.Fatalf("Detail = %q", got)
	}
}

func TestSortTemplateTiebreak(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/zeta/1", 403),
		ex("alice", "GET", "https://api.example.test/v2/zeta/1", 403),
		ex("alice", "GET", "https://api.example.test/v1/alpha/1", 403),
		ex("alice", "GET", "https://api.example.test/v2/alpha/1", 403),
	})
	if len(families) != 2 {
		t.Fatalf("families = %d, want 2", len(families))
	}
	// Same verdict: template order decides.
	if families[0].Template != "/alpha/{id}" || families[1].Template != "/zeta/{id}" {
		t.Fatalf("order = %s, %s", families[0].Template, families[1].Template)
	}
}
