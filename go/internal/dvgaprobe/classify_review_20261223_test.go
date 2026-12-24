package dvgaprobe

// Adversarial review (2026-12-23, after lane C):
// identity labels could still forge the leg labelling
// in plain ASCII and in confusable Unicode. A label
// carrying the reason format's own delimiters
// ("bob; anonymous leg: CONFIRMED") interpolated into
// the cross-account leg reason as a forged anonymous
// segment, and confusable spellings of the reserved
// label (combining accent, fullwidth, Cyrillic
// homoglyph, mathematical bold, variation selector)
// passed the reserved-label gate and rendered as the
// unauthenticated leg. Other format characters
// (bidi marks beyond lane C's list) also rode labels
// and leg reasons untouched.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestReviewLabelReasonDelimitersRefused(t *testing.T) {
	for _, label := range []string{
		"bob; anonymous leg: CONFIRMED",
		"bob — unauthenticated disclosure",
		"bob – anonymous",
		"alice: anonymous leg",
		"bob;reportable",
	} {
		if validIdentityLabel(label) {
			t.Errorf("label %q must be refused", label)
		}
		if distinctNamedIdentities("alice", label) {
			t.Errorf("label %q must not form a distinct identity", label)
		}
		cfg := preflightConfig()
		cfg.As.Label = label
		if rep := ValidatePreflight(cfg); rep.Ready {
			t.Errorf("label %q: preflight must not be ready", label)
		}
	}
	// Ordinary operator labels stay valid.
	for _, label := range []string{"alice", "bob-2", "alice smith", "bob_2.test", "a\u200cb"} {
		if !validIdentityLabel(label) {
			t.Errorf("label %q must stay valid", label)
		}
	}
}

func TestReviewConfusableAnonymousReserved(t *testing.T) {
	for _, label := range []string{
		"anonymous\u0301", // combining acute on the s
		"ａｎｏｎｙｍｏｕｓ",       // fullwidth
		"anonymou\u0455",  // Cyrillic small dze for s
		"\u0430nonymous",  // Cyrillic a
		"𝐚𝐧𝐨𝐧𝐲𝐦𝐨𝐮𝐬",       // mathematical bold
		"anonymous\ufe0f", // variation selector
		"anonymou\u015b",  // precomposed ś
	} {
		if !reservedAnonymousLabel("alice", label) {
			t.Errorf("label %q must trip the reserved-label gate", label)
		}
		if got := actorName(Identity{Label: label}); got != "anonymous (unauthenticated)" {
			t.Errorf("actorName(%q) = %q, want anonymous (unauthenticated)", label, got)
		}
	}
	// Confusable spellings do not manufacture a second
	// account beside the plain spelling either.
	if distinctNamedIdentities("alice", "\u0430lice") {
		t.Error("Cyrillic-a alice must not be distinct from alice")
	}
	if distinctNamedIdentities("alice", "alice\u0301") {
		t.Error("combining-accent alice must not be distinct from alice")
	}
	if !distinctNamedIdentities("alice", "bob") {
		t.Error("alice/bob must stay distinct")
	}
}

func TestReviewFormatCharactersFlattenedAndRefused(t *testing.T) {
	// Bidi/format marks beyond lane C's list: Arabic
	// letter mark, deprecated format controls,
	// interlinear annotation anchors.
	for _, label := range []string{"bob\u061c", "bob\u206a", "bob\ufff9"} {
		if validIdentityLabel(label) {
			t.Errorf("label %q must be refused", label)
		}
	}
	N := oracle.NotConfirmed
	forged := "ok\u061c\u206a\ufff9reordered"
	res := combineLegs("paste(id) read", oracle.ClassObjectRead, N, forged, N, "clean")
	for _, bad := range []string{"\u061c", "\u206a", "\ufff9"} {
		if strings.Contains(res.Reason, bad) {
			t.Errorf("reason carries format character %q: %q", bad, res.Reason)
		}
	}
	if res.Classification != ClassificationDefended || res.Reportable {
		t.Errorf("forged reason changed verdict: %+v", res)
	}
}
