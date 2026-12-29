package cachestorageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: the caches object reached
// through an alias, destructuring, a frame window or
// document.defaultView is the same Cache Storage shape,
// and .call/.apply/.bind spellings are the same call.
// A locally shadowed caches binding is not the global
// object, while the qualified spelling stays live.
// Alias tracking is source-ordered: a use before the
// assignment or after reassignment does not count.

func h29Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestHardening20261229AliasAndFrameShapes(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>const c = caches; c.open('v1')</script>`, VerdictOpen},
		{`<script>const c = window.caches; c.match(req)</script>`, VerdictMatch},
		{`<script>let c; c = caches; c.open('v1')</script>`, VerdictOpen},
		{`<script>const c = caches; const d = c; d.open('v1')</script>`, VerdictOpen},
		{`<script>const {caches: c} = window; c.open('v1')</script>`, VerdictOpen},
		{`<script>const {caches} = window; caches.open('v1')</script>`, VerdictOpen},
		{`<script>top.caches.open('v1')</script>`, VerdictOpen},
		{`<script>parent.caches.match(req)</script>`, VerdictMatch},
		{`<script>frames[0].caches.open('v1')</script>`, VerdictOpen},
		{`<script>opener.caches.open('v1')</script>`, VerdictOpen},
		{`<script>window.top.caches.open('v1')</script>`, VerdictOpen},
		{`<script>document.defaultView.caches.open('v1')</script>`, VerdictOpen},
		{`<script>const c = top.caches; c.open('v1')</script>`, VerdictOpen},
		{`<script>caches.open.call(caches, 'v1')</script>`, VerdictOpen},
		{`<script>caches.match.apply(caches, [req])</script>`, VerdictMatch},
		{`<script>caches.open.bind(caches)('v1')</script>`, VerdictOpen},
		{`<script>const f = caches.open.bind(caches); f('v1')</script>`, VerdictOpen},
		{`<script>caches.open('v1')</script>`, VerdictOpen},
	}
	for _, c := range cases {
		if got := h29Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	if got := h29Verdicts(`<script>const c = caches; c.open('v1')</script>`,
		"http://app.example.test/x"); got[VerdictInsecureContext] == 0 {
		t.Errorf("alias shape on http not loud: %v", got)
	}
	// Exactly one hit for the destructured global: the
	// alias path must not double-count the direct shape.
	got := h29Verdicts(`<script>const {caches} = window; caches.open('v1')</script>`,
		"https://app.example.test/x")
	if got[VerdictOpen] != 1 {
		t.Errorf("destructured caches hits = %v, want 1", got)
	}
}

func TestHardening20261229ShadowAndStaleAliasInert(t *testing.T) {
	inert := []string{
		`<script>const caches = {open(){}}; caches.open('v1')</script>`,
		`<script>function f(caches) { caches.open('v1'); }</script>`,
		`<script type="module">import caches from "x"; caches.open('v1')</script>`,
		`<script>let top = {caches: {open(){}}}; top.caches.open('v1')</script>`,
		`<script>foo.top.caches.open('v1')</script>`,
		`<script>foo.caches.open('v1')</script>`,
		`<script>c.open('v1'); const c = caches;</script>`,
		`<script>let c = caches; c = other; c.open('v1')</script>`,
		`<script>const c = foo.caches; c.open('v1')</script>`,
		`<script>const f = caches.open.bind(caches);</script>`,
		`<script>let f = caches.open.bind(caches); f = other; f('v1')</script>`,
	}
	for _, body := range inert {
		if got := h29Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
	// Positive controls: the qualified spelling past a
	// bare-name shadow, and a use before reassignment.
	got := h29Verdicts(
		`<script>const caches = {}; window.caches.open('v1')</script>`,
		"https://app.example.test/x")
	if got[VerdictOpen] == 0 {
		t.Errorf("window.caches past shadow missed: %v", got)
	}
	got = h29Verdicts(
		`<script>let c = caches; c.open('v1'); c = other; c.match(req)</script>`,
		"https://app.example.test/x")
	if got[VerdictOpen] != 1 || got[VerdictMatch] != 0 {
		t.Errorf("alias before/after reassignment: %v", got)
	}
}
