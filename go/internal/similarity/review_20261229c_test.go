package similarity

import "testing"

// Review 2026-12-29c: <template> content is inert — the
// browser parses it into a separate document fragment and
// renders none of it until script clones it — yet
// renderedText kept it as page text. A cross body
// otherwise near-identical to the owner's that merely
// carried a login template (the standard shape of a
// client-side login form waiting to be cloned) scored
// "Not bypassed" via the enforcement detector, hiding a
// real bypass behind markup nobody was shown. Nested
// templates stay inert through the inner close, and an
// unterminated template swallows the rest.
func TestReview20261229cTemplateContentNotRendered(t *testing.T) {
	owner := Response{Status: 200, Body: wave25Body}
	for _, cross := range []string{
		wave25Body + " <template>login</template>",
		wave25Body + " <template><form>please sign in</form></template>",
		wave25Body + " <template><template>hello</template>login</template>",
		wave25Body + " <template>log<b>in</b></template>",
		wave25Body + " <template>login",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict == NotBypassed {
			t.Errorf("inert template deny word in %q = %+v, want detector quiet", cross, r)
		}
	}
	// Positive controls: a deny word after the template
	// closes is rendered text and still matches, a
	// template-looking word in plain text is not markup,
	// and the plain deny word still matches.
	for _, cross := range []string{
		wave25Body + " <template>hello</template> login",
		wave25Body + " <template>hello</template><p>please sign in</p>",
		wave25Body + " login",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != NotBypassed {
			t.Errorf("rendered deny word in %q = %+v, want Not bypassed", cross, r)
		}
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
}
