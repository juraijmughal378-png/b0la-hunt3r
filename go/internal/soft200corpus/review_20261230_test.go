package soft200corpus

import "testing"

// Review 2026-12-30 (lane U wave3): differcorpus.Validate
// learned on 2026-12-29 to refuse pair IDs that render as
// one scorecard identity (case variants, NFC vs NFD), but
// soft200corpus.Validate still compared case IDs exactly
// (trimmed only). Two cases whose IDs print identically in
// a mismatch report are one identity to every reader, so
// Validate must refuse them like exact duplicates; a lone
// U+FFFD / combining-mark-only ID is an encoding artefact,
// not an identity.
func TestReview20261230ValidateDuplicateIDEncodings(t *testing.T) {
	base := Corpus()[0]
	other := Corpus()[1]

	for name, ids := range map[string][2]string{
		"case variant": {"soft200-case-01", "SOFT200-CASE-01"},
		"NFC vs NFD":   {"josé-case", "jose\u0301-case"},
	} {
		a, b := base, other
		a.ID, b.ID = ids[0], ids[1]
		if err := Validate([]Case{a, b}); err == nil {
			t.Errorf("%s: duplicate-rendering IDs %q/%q accepted", name, ids[0], ids[1])
		}
	}
	for _, id := range []string{"case-\uFFFD", "\u0301"} {
		c := base
		c.ID = id
		if err := Validate([]Case{c}); err == nil {
			t.Errorf("encoding-artefact ID %q accepted", id)
		}
	}

	// Positive controls: distinct IDs, including distinct
	// accented spellings, still validate, and the built-in
	// corpus is untouched.
	a, b := base, other
	a.ID, b.ID = "josé-case", "maría-case"
	if err := Validate([]Case{a, b}); err != nil {
		t.Errorf("distinct accented IDs rejected: %v", err)
	}
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v, want nil", err)
	}
	if rep := Score(); rep.Total != 86 || rep.Correct != rep.Total {
		t.Errorf("Score() = %d/%d correct, want 86/86", rep.Correct, rep.Total)
	}
}
