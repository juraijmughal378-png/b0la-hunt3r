package similarity

import (
	"strings"
	"testing"
)

// Review 2026-12-29: an enforcement page can spell the
// deny word with HTML character references —
// "log&#105;n" renders as "login" in the browser — yet
// the raw substring detector missed it, so a cross body
// otherwise near-identical to the owner's scored
// "Bypassed!" instead of "Not bypassed" via the
// enforcement detector.
func TestReview20261229EntityEncodedDenyWord(t *testing.T) {
	owner := Response{Status: 200, Body: wave25Body}
	for _, cross := range []string{
		wave25Body + " log&#105;n",         // decimal reference
		wave25Body + " log&#x69;n",         // hex reference
		wave25Body + " please sign&#32;in", // encoded space in a phrase
		wave25Body + " log&#8203;in",       // encoded zero-width space
	} {
		r := Flag(owner, Response{Status: 200, Body: cross})
		if r.Verdict != NotBypassed ||
			!strings.Contains(r.Reason, "enforcement-detector") {
			t.Errorf("entity-encoded deny word in %q = %+v, want Not bypassed via detector",
				cross, r)
		}
	}
	// Positive controls: a double-encoded reference
	// renders as the literal text "&#105;", not "i", and
	// "logiin" is not the deny word; neither trips the
	// detector (their verdict is similarity's alone),
	// the identical plain body still bypasses, and the
	// plain deny word still matches.
	for _, cross := range []string{
		wave25Body + " log&amp;#105;n",
		wave25Body + " log&#105;in",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict == NotBypassed {
			t.Errorf("benign entity lookalike %q = %+v, want no detector match", cross, r)
		}
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
	if r := Flag(owner, Response{Status: 200, Body: wave25Body + " login"}); r.Verdict != NotBypassed {
		t.Errorf("plain deny word missed: %+v", r)
	}
}
