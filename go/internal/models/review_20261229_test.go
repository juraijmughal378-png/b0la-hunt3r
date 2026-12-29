package models

import (
	"strings"
	"testing"
)

// Review 2026-12-29 (lane F): braille blank (U+2800)
// renders as nothing in a rendered label, like the
// Hangul fillers and object-replacement character
// foldControls already folds, but it survived into
// Identity.String — an invisible payload in a log line.
func TestReview20261229BrailleBlankLabelFolded(t *testing.T) {
	id := Identity{Label: "al\u2800ice", Role: RoleAdmin}
	if got := id.String(); strings.ContainsRune(got, '\u2800') {
		t.Errorf("Identity.String() kept braille blank: %q", got)
	}
	// Positive control: ordinary unicode survives.
	id = Identity{Label: "alïce", Role: RoleUser}
	if got := id.String(); !strings.Contains(got, "alïce") {
		t.Errorf("Identity.String() mangled ordinary label: %q", got)
	}
}
