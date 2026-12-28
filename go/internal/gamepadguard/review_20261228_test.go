package gamepadguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: concatenated bracket member access.
// navigator['get'+'Gamepads']() is the same property access
// as navigator.getGamepads() — the concatenated literal is a
// compile-time constant string — and likewise
// window['add'+'EventListener']('gamepadconnected', f) and
// window['on'+'gamepadconnected'] = f really register the
// handler. lexJS only folded a single-literal bracket, so
// every concatenated spelling evaded the inventory
// (filepickerguard already folds the concatenated form).

func review20261228Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228BracketConcatSpellings(t *testing.T) {
	const https = "https://app.example.test/x"
	cases := []struct{ body, verdict string }{
		{`<script>navigator['get'+'Gamepads']()</script>`, VerdictGetGamepads},
		{`<script>navigator?.['get'+'Gamepads']?.()</script>`, VerdictGetGamepads},
		{`<script>window['nav'+'igator']['get'+'Gamepads']()</script>`, VerdictGetGamepads},
		{`<script>window['add'+'EventListener']('gamepadconnected', f)</script>`, VerdictConnectedEvent},
		{`<script>window['on'+'gamepadconnected'] = f</script>`, VerdictConnectedEvent},
		{`<script>window['on'+'gamepaddisconnected'] = f</script>`, VerdictDisconnectedEvent},
	}
	for _, c := range cases {
		if got := review20261228Verdicts(c.body, https); got[c.verdict] != 1 {
			t.Errorf("bracket-concat spelling %q: want %s x1, got %v", c.body, c.verdict, got)
		}
	}
	// The loud shape must survive the spelling too.
	if got := review20261228Verdicts(
		`<script>navigator['get'+'Gamepads']()</script>`,
		"http://app.example.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("insecure bracket-concat spelling: got %v", got)
	}
	// Positive control: the plain call still inventories.
	if got := review20261228Verdicts(
		`<script>navigator.getGamepads()</script>`, https); got[VerdictGetGamepads] != 1 {
		t.Errorf("positive control plain call: got %v", got)
	}
	// Inert controls: a concatenated lookalike name and a
	// foreign object's navigator stay inert.
	for _, body := range []string{
		`<script>navigator['get'+'Gamepads2']()</script>`,
		`<script>foo.navigator['get'+'Gamepads']()</script>`,
		`<script>window['on'+'gamepadconnected2'] = f</script>`,
	} {
		if got := review20261228Verdicts(body, https); len(got) != 0 {
			t.Errorf("inert control %q flagged: %v", body, got)
		}
	}
}
