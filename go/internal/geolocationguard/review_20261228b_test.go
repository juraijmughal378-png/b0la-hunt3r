package geolocationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 second pass: shadowed navigator and stale
// aliases must stay inert; chained/non-first-destructured
// aliases, bind-then-call, Reflect.apply, parenthesised
// receivers, javascript: links and iframe srcdoc are real
// shapes that must inventory.
func review20261228bVerdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228bLiveShapes(t *testing.T) {
	for _, body := range []string{
		`<script>navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>const navigator = fake; window.navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>const g = navigator.geolocation; const h = g; h.getCurrentPosition(f)</script>`,
		`<script>const {foo, geolocation: g} = navigator; g.getCurrentPosition(f)</script>`,
		`<script>const {foo, getCurrentPosition: g} = navigator.geolocation; g(f)</script>`,
		`<script>const {geolocation: {foo, getCurrentPosition: g}} = navigator; g(f)</script>`,
		`<script>const g = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation); g(f)</script>`,
		`<script>Reflect.apply(navigator.geolocation.getCurrentPosition, navigator.geolocation, [f])</script>`,
		`<script>(navigator.geolocation).getCurrentPosition(f)</script>`,
		`<script>(navigator).geolocation.getCurrentPosition(f)</script>`,
		`<script>const nav = navigator; nav.geolocation.getCurrentPosition(f)</script>`,
		`<a href="javascript:navigator.geolocation.getCurrentPosition(f)">x</a>`,
		`<iframe srcdoc="<script>navigator.geolocation.getCurrentPosition(f)</script>"></iframe>`,
	} {
		if got := review20261228bVerdicts(body); got[VerdictGetPosition] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228bInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>const navigator = fake; navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>function f(navigator) { navigator.geolocation.getCurrentPosition(f) }</script>`,
		`<script>const o = {m(navigator) { navigator.geolocation.getCurrentPosition(f) }}</script>`,
		`<script>let g = navigator.geolocation; g = {}; g.getCurrentPosition(f)</script>`,
		`<script>g.getCurrentPosition(f); const g = navigator.geolocation</script>`,
		`<script>let g = navigator.geolocation.getCurrentPosition; g = foo; g(f)</script>`,
		`<script>g(f); const g = navigator.geolocation.getCurrentPosition</script>`,
		`<script>const g = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation)</script>`,
		`<div href="javascript:navigator.geolocation.getCurrentPosition(f)"></div>`,
		`<iframe sandbox srcdoc="<script>navigator.geolocation.getCurrentPosition(f)</script>"></iframe>`,
	} {
		if got := review20261228bVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}
