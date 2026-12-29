package differcorpus

import "testing"

// Lane AP second pass (2026-12-29): duplicate pair IDs
// under a different encoding. IDs that render as the
// same scorecard text — case variants, NFC vs NFD
// spellings, invalid UTF-8 collapsing to U+FFFD — are
// one identity to every reader of the summary, so
// Validate must refuse them like exact duplicates.
func TestLaneAP20261229bValidateDuplicateIDEncodings(t *testing.T) {
	base := Corpus()[0]
	other := Corpus()[1]

	for name, ids := range map[string][2]string{
		"case variant":   {"json-pair-01", "JSON-PAIR-01"},
		"NFC vs NFD":     {"josé-pair", "jose\u0301-pair"},
		"invalid UTF-8":  {"pair-\xff", "pair-\xfe"},
		"replacement":    {"pair-\uFFFD", "pair-\uFFFD"},
		"padded variant": {" pair-01 ", "pair-01"},
	} {
		a, b := base, other
		a.ID, b.ID = ids[0], ids[1]
		if err := Validate([]Pair{a, b}); err == nil {
			t.Errorf("%s: duplicate-rendering IDs %q/%q accepted",
				name, ids[0], ids[1])
		}
	}
	// A single ID carrying invalid UTF-8 or U+FFFD is an
	// encoding artefact, not an identity.
	for _, id := range []string{"pair-\xff", "pair-\uFFFD"} {
		a := base
		a.ID = id
		if err := Validate([]Pair{a}); err == nil {
			t.Errorf("encoding-artefact ID %q accepted", id)
		}
	}
	// Positive controls: distinct IDs, including
	// distinct accented spellings, still validate, and
	// the built-in corpus is untouched.
	a, b := base, other
	a.ID, b.ID = "josé-pair", "maría-pair"
	if err := Validate([]Pair{a, b}); err != nil {
		t.Errorf("distinct accented IDs rejected: %v", err)
	}
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v", err)
	}
}
