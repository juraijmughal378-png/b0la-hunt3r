package basetag

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a credential-bearing base href makes every
// relative reference inherit those credentials; the
// shape must record that category (never the value).
func TestReview20261229CredentialBearingBaseShape(t *testing.T) {
	const home = "https://app.example.test/home"
	entries := Analyze([]models.Exchange{page(home,
		`<base href="https://user:hunter2secret@app.example.test/app/">`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase ||
		len(entries[0].Shapes) != 1 ||
		!strings.Contains(entries[0].Shapes[0], "credentials") {
		t.Fatalf("credential base shape not recorded: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "hunter2secret") ||
		strings.Contains(strings.Join(entries[0].Shapes, ","), "hunter2secret") {
		t.Fatalf("credential value leaked: %+v", entries)
	}
	// Controls: plain same-origin and cross-origin bases
	// keep their shapes and verdicts.
	entries = Analyze([]models.Exchange{page(home, `<base href="/app/">`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase ||
		len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != "base:relative" {
		t.Errorf("relative base control: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home,
		`<base href="https://evil.example.test/app/">`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase || !entries[0].Loud {
		t.Errorf("cross-origin base control: %+v", entries)
	}
}
