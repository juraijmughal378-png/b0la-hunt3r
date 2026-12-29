package soft200corpus

import "testing"

// Review 2026-12-29b: Validate rejects case IDs carrying
// control/format characters so IDs cannot forge or
// disguise a report line, but its check covered only
// category Cc/Cf. Invisible characters outside Cf —
// variation selectors and the combining grapheme joiner
// (Mn), Khmer/Mongolian inherent marks, Hangul fillers
// (Lo) — render as nothing, so "case-a" and
// "case-a<VS16>" are two IDs that print identically in
// every mismatch report: a duplicate in effect that
// uniqueness cannot tell apart. Invalid UTF-8 likewise
// slipped through (it iterates as U+FFFD, neither control
// nor format) and prints mangled.
func TestReview20261229bInvisibleIDRejected(t *testing.T) {
	base := Corpus()[0]
	for name, id := range map[string]string{
		"variation selector":    "case-a\ufe0f",
		"grapheme joiner":       "case\u034f-a",
		"khmer inherent":        "case-a\u17b4",
		"mongolian free var":    "case-a\u180b",
		"hangul filler":         "case-a\u3164",
		"tag variation":         "case-a\U000e0100",
		"invalid utf-8":         "case-\xffa",
		"duplicate of existing": base.ID + "\ufe0f",
	} {
		c := base
		c.ID = id
		c.Cross.Body = `{"error":"different-` + name + `"}`
		if err := Validate([]Case{c}); err == nil {
			t.Errorf("Validate accepted %s ID %q", name, id)
		}
	}
	// The disguised duplicate beside the original is the
	// concrete harm: two cases, one printed ID.
	dup := base
	dup.ID = base.ID + "\ufe0f"
	dup.Cross.Body = `{"error":"different"}`
	if err := Validate([]Case{base, dup}); err == nil {
		t.Error("Validate accepted invisible-suffixed duplicate ID")
	}
	// Positive controls: visible combining marks (an
	// accented letter), ordinary punctuation/digits and
	// the built-in corpus still validate.
	for _, id := range []string{"cafe\u0301-case", "case-a_2", "Case-A"} {
		c := base
		c.ID = id
		if err := Validate([]Case{c}); err != nil {
			t.Errorf("Validate(ID %q) = %v, want nil", id, err)
		}
	}
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v, want nil", err)
	}
}
