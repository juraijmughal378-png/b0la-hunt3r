package targetblank

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: a form submitted with
// target="_blank" opens the same new browsing context
// as a _blank link, with the same opener exposure when
// rel carries no noopener/noreferrer.
func TestReview20261229bFormTargetBlank(t *testing.T) {
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<form action="https://evil.example.test/submit" target="_blank"><input type="submit"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoRel || !entries[0].Loud {
		t.Fatalf("cross-origin form entries = %+v, want loud no-rel", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<form action="https://evil.example.test/submit" target="_blank" rel="noopener"><input type="submit"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictProtected || entries[0].Loud {
		t.Fatalf("protected form entries = %+v, want quiet protected", entries)
	}
	// Controls: a same-origin form is quiet inventory, a
	// form without _blank is not a shape, and the plain
	// link spelling still fires.
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<form action="/submit" target="_blank"><input type="submit"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel || entries[0].Loud {
		t.Fatalf("same-origin form entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<form action="https://evil.example.test/submit"><input type="submit"></form>`)})
	if len(entries) != 0 {
		t.Fatalf("no-target form entries = %+v, want none", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<a href="https://evil.example.test/" target="_blank">x</a>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoRel {
		t.Fatalf("link control entries = %+v", entries)
	}
}
