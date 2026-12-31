package similarity

import (
	"fmt"
	"strings"
	"testing"
)

// Lane D 2026-12-31, similarity FP traps. The baseline is
// frozen (thresholds and deny precedence are pinned by
// earlier waves), so these tests pin its two known false
// positives honestly instead of retuning it: a shared page
// template whose private field differs, and an identity
// echo (cross identity's own profile in the same template),
// both score "Bypassed!" on token similarity alone. That is
// exactly the triage cost the benchmark measures against
// the deterministic oracle; the Reason must at least carry
// the true similarity so a human sees it is template mass,
// not proof. Positive controls: identical private body
// bypasses, a refusal page does not.
func TestLaneD20261231SharedTemplateAndIdentityEcho(t *testing.T) {
	var tmpl strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&tmpl, "templateword%d ", i)
	}
	owner := Response{Status: 200, Body: tmpl.String() +
		"owner private diary entry friday"}
	cross := Response{Status: 200, Body: tmpl.String() +
		"cross own shopping list saturday"}
	r := Flag(owner, cross)
	if r.Verdict != Bypassed {
		t.Fatalf("shared template = %+v, want pinned Bypassed! FP", r)
	}
	if r.Similarity < 0.85 || !strings.Contains(r.Reason, "similarity") {
		t.Errorf("shared-template reason does not carry similarity: %+v", r)
	}
	// Identity echo: same template, only the echoed
	// identity fields differ.
	ownerEcho := Response{Status: 200, Body: tmpl.String() + "viewer alice id 42"}
	crossEcho := Response{Status: 200, Body: tmpl.String() + "viewer bob id 43"}
	if r := Flag(ownerEcho, crossEcho); r.Verdict != Bypassed {
		t.Errorf("identity echo = %+v, want pinned Bypassed! FP", r)
	}
	// Positive controls.
	if r := Flag(owner, owner); r.Verdict != Bypassed || r.Similarity != 1 {
		t.Errorf("identical body = %+v, want Bypassed! sim 1", r)
	}
	if r := Flag(owner, Response{Status: 403, Body: "forbidden"}); r.Verdict != NotBypassed {
		t.Errorf("refusal = %+v, want Not bypassed", r)
	}
}

// Deny-word evasion spellings a browser renders as the
// same word: fullwidth and mathematical-bold "login".
// foldCase left both untouched, so an enforcement page in
// either spelling evaded the detector and could score
// Bypassed! on similarity. Positive control: a visible
// lookalike with a Cyrillic letter still does not match
// (pinned), and ordinary identical data still bypasses.
func TestLaneD20261231DenyWordRenderedSpellings(t *testing.T) {
	owner := Response{Status: 200, Body: "alpha bravo charlie delta echo foxtrot golf hotel india juliet"}
	for _, cross := range []string{
		owner.Body + " ｌｏｇｉｎ",
		owner.Body + " 𝐥𝐨𝐠𝐢𝐧",
		owner.Body + " 𝗅𝗈𝗀𝗂𝗇",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != NotBypassed {
			t.Errorf("cross %q = %+v, want Not bypassed via detector", cross, r)
		}
	}
	// Tokens deliberately do not fold these spellings
	// (pinned no-NFKC token set); only the detector does.
	if got := Jaccard(Tokens("login alpha"), Tokens("ｌｏｇｉｎ alpha")); got == 1 {
		t.Errorf("fullwidth token Jaccard = 1, want pinned no-NFKC difference")
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("identical = %+v, want Bypassed!", r)
	}
}

// Rendered-text traps: <title> and <textarea> content and
// an <input> value are shown to the user, while <noscript>
// content is shown only with scripting off. A deny word
// that exists only inside a script/template/comment stays
// invisible (pinned earlier); a deny word in the title of
// an otherwise identical cross page is a real login page
// signal and must trip the detector.
func TestLaneD20261231RenderedTextTraps(t *testing.T) {
	var body strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&body, "templateword%d ", i)
	}
	owner := Response{Status: 200, Body: body.String()}
	// Invisible carriers stay invisible.
	for _, cross := range []string{
		owner.Body + " <script>login</script>",
		owner.Body + " <!-- login -->",
		owner.Body + " <template>login</template>",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != Bypassed {
			t.Errorf("invisible deny word %q = %+v, want Bypassed!", cross, r)
		}
	}
	// Visible carriers trip the detector.
	for _, cross := range []string{
		owner.Body + " <title>login</title>",
		owner.Body + " <textarea>login</textarea>",
		owner.Body + " <button>login</button>",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != NotBypassed {
			t.Errorf("visible deny word %q = %+v, want Not bypassed", cross, r)
		}
	}
}

// Wave 2: deny words in attributes a user actually sees
// (placeholder, alt, title tooltip) versus attributes
// nobody sees (data-*, href). A login placeholder on an
// otherwise identical cross page is a login form; a
// data-login analytics attribute is not page text.
// Positive control: identical body still bypasses.
func TestLaneD20261231AttributeDenyTraps(t *testing.T) {
	var body strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&body, "templateword%d ", i)
	}
	owner := Response{Status: 200, Body: body.String()}
	for _, cross := range []string{
		owner.Body + ` <input placeholder="login">`,
		owner.Body + ` <img alt="login">`,
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != NotBypassed {
			t.Errorf("visible attribute deny word %q = %+v, want Not bypassed", cross, r)
		}
	}
	for _, cross := range []string{
		owner.Body + ` <div data-action="login"></div>`,
		owner.Body + ` <a href="/login">home</a>`,
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != Bypassed {
			t.Errorf("invisible attribute deny word %q = %+v, want Bypassed!", cross, r)
		}
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("identical = %+v, want Bypassed!", r)
	}
}

// Wave 3: content a browser does not show — a closed
// <details> body, a closed <dialog>, a hidden element —
// must not trip the enforcement detector on an otherwise
// identical cross page. The <summary> of a details and an
// open dialog do show. Positive control: identical body
// bypasses.
func TestLaneD20261231HiddenContentTraps(t *testing.T) {
	var body strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&body, "templateword%d ", i)
	}
	owner := Response{Status: 200, Body: body.String()}
	for _, cross := range []string{
		owner.Body + " <details><summary>more</summary>login</details>",
		owner.Body + " <dialog>login</dialog>",
		owner.Body + " <div hidden>login</div>",
		owner.Body + ` <div style="display:none">login</div>`,
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != Bypassed {
			t.Errorf("hidden deny word %q = %+v, want Bypassed!", cross, r)
		}
	}
	for _, cross := range []string{
		owner.Body + " <details open><summary>more</summary>login</details>",
		owner.Body + " <details><summary>login</summary>more</details>",
		owner.Body + " <dialog open>login</dialog>",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != NotBypassed {
			t.Errorf("shown deny word %q = %+v, want Not bypassed", cross, r)
		}
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("identical = %+v, want Bypassed!", r)
	}
}

// Wave 4: nested hidden content and a hidden summary.
// A login word inside a hidden element nested in a
// closed details, or in a summary that is itself
// hidden, renders nowhere. Positive control: a shown
// summary trips the detector.
func TestLaneD20261231NestedHiddenTraps(t *testing.T) {
	var body strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&body, "templateword%d ", i)
	}
	owner := Response{Status: 200, Body: body.String()}
	for _, cross := range []string{
		owner.Body + " <details><summary hidden>login</summary>more</details>",
		owner.Body + " <div hidden><details open><summary>login</summary></details></div>",
		owner.Body + " <details><summary>more</summary><div>login</div></details>",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != Bypassed {
			t.Errorf("nested hidden deny word %q = %+v, want Bypassed!", cross, r)
		}
	}
	cross := owner.Body + " <details><summary>login</summary>more</details>"
	if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != NotBypassed {
		t.Errorf("shown summary = %+v, want Not bypassed", r)
	}
}

// Wave 5 property sweep: similarity stays in [0,1],
// verdicts stay in the frozen set, and Flag is
// deterministic across repeats.
func TestLaneD20261231FlagInvariantSweep(t *testing.T) {
	bodies := []string{
		"", "login", "alpha bravo charlie",
		"<html><body>alpha bravo</body></html>",
		"ｌｏｇｉｎ alpha", "<details><summary>login</summary>x</details>",
	}
	for _, ob := range bodies {
		for _, cb := range bodies {
			r := Flag(Response{Status: 200, Body: ob},
				Response{Status: 200, Body: cb})
			if r.Similarity < 0 || r.Similarity > 1 {
				t.Errorf("similarity %v out of range", r.Similarity)
			}
			switch r.Verdict {
			case Bypassed, NotBypassed, EnforcedUnknown:
			default:
				t.Errorf("verdict %q outside frozen set", r.Verdict)
			}
			if again := Flag(Response{Status: 200, Body: ob},
				Response{Status: 200, Body: cb}); again != r {
				t.Errorf("nondeterministic Flag: %+v vs %+v", r, again)
			}
		}
	}
}

// Wave 6: deep nesting of hidden/details elements stays
// correct (and terminates): the outermost hidden element
// swallows the rest, however deep.
func TestLaneD20261231DeepNestingHidden(t *testing.T) {
	var body strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&body, "templateword%d ", i)
	}
	owner := Response{Status: 200, Body: body.String()}
	var cross strings.Builder
	cross.WriteString(owner.Body)
	for i := 0; i < 200; i++ {
		cross.WriteString("<div hidden>")
	}
	cross.WriteString("login")
	for i := 0; i < 200; i++ {
		cross.WriteString("</div>")
	}
	if r := Flag(owner, Response{Status: 200, Body: cross.String()}); r.Verdict != Bypassed {
		t.Errorf("deep hidden login = %+v, want Bypassed!", r)
	}
	// Unterminated hidden element swallows the rest.
	cross.Reset()
	cross.WriteString(owner.Body + " <div hidden>login")
	if r := Flag(owner, Response{Status: 200, Body: cross.String()}); r.Verdict != Bypassed {
		t.Errorf("unterminated hidden login = %+v, want Bypassed!", r)
	}
}
