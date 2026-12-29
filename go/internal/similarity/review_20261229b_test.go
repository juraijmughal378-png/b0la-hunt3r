package similarity

import (
	"strings"
	"testing"
)

// Review 2026-12-29b: an enforcement page can split the
// deny word with inline markup — "log<b>in</b>" renders
// as the single word "login" — yet the raw substring
// detector missed it, so a cross body otherwise
// near-identical to the owner's scored "Bypassed!"
// instead of "Not bypassed" via the enforcement
// detector. Comments between the halves render as
// nothing too.
func TestReview20261229bInlineMarkupSplitDenyWord(t *testing.T) {
	owner := Response{Status: 200, Body: wave25Body}
	for _, cross := range []string{
		wave25Body + " log<b>in</b>",
		wave25Body + " <span>log</span><span>in</span>",
		wave25Body + " log<!-- session -->in",
		wave25Body + " please <em>sign</em> in",
		wave25Body + " log<b>&#105;n</b>", // markup + entity
	} {
		r := Flag(owner, Response{Status: 200, Body: cross})
		if r.Verdict != NotBypassed ||
			!strings.Contains(r.Reason, "enforcement-detector") {
			t.Errorf("markup-split deny word in %q = %+v, want Not bypassed via detector",
				cross, r)
		}
	}
	// Positive controls: halves in separate block elements
	// render as separate text, not one word; a deny word
	// only inside an attribute value or a script is not
	// rendered text; an entity-encoded tag is literal text
	// ("log<b>in" on the page), not markup; and "logout"
	// is not the deny word. None trips the detector.
	for _, cross := range []string{
		wave25Body + " log</p><p>in",
		wave25Body + ` <span title="login">hello</span>`,
		wave25Body + " <script>login</script>",
		wave25Body + " log&#60;b&#62;in",
		wave25Body + " log<b>out</b>",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict == NotBypassed {
			t.Errorf("benign markup lookalike %q = %+v, want no detector match", cross, r)
		}
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
	if r := Flag(owner, Response{Status: 200, Body: wave25Body + " login"}); r.Verdict != NotBypassed {
		t.Errorf("plain deny word missed: %+v", r)
	}
}
