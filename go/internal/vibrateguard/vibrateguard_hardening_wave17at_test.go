package vibrateguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave17 AT: split-literal bracket spellings (prefilter),
// bind/call/apply invocation, wider destructuring, more
// shadow bindings, and more alias-reassignment forms.

func wave17atHits(body string) int {
	hits := 0
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		hits += e.Hits
	}
	return hits
}

func TestWave17atLiveSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator['v'+'ibrate'](200)</script>`,
		`<script>window['n'+'avigator']['v'+'ibrate'](200)</script>`,
		`<script>navigator.vibrate.bind(navigator)(200)</script>`,
		`<script>const v = navigator.vibrate; v.call(navigator, 200)</script>`,
		`<script>const v = navigator.vibrate; v.apply(navigator, [200])</script>`,
		`<script>const v = navigator.vibrate; v.bind(navigator)(200)</script>`,
		`<script>const n = navigator; n.vibrate.bind(n)(200)</script>`,
		`<script>const {vibrate: v, userAgent} = navigator; v(200)</script>`,
		`<script>const {userAgent, vibrate} = navigator; vibrate(200)</script>`,
		`<script>const {vibrate = fallback} = navigator; vibrate(200)</script>`,
		`<script>const {vibrate: v = fallback} = navigator; v.call(navigator, 200)</script>`,
		// Destructuring the real navigator off the global
		// is not shadowing.
		`<script>const {navigator} = window; navigator.vibrate(200)</script>`,
		// A qualified spelling counts despite a local shadow.
		`<script>const navigator = fake; window.navigator.vibrate(200)</script>`,
	} {
		if got := wave17atHits(body); got != 1 {
			t.Errorf("live spelling hits=%d want 1: %q", got, body)
		}
	}
}

func TestWave17atShadowAndDeadAliasInert(t *testing.T) {
	for _, body := range []string{
		`<script>try {} catch (navigator) { navigator.vibrate(200) }</script>`,
		`<script>const f = (navigator) => navigator.vibrate(200);</script>`,
		`<script>const f = ({navigator}) => navigator.vibrate(200);</script>`,
		`<script>const f = (navigator = fake) => navigator.vibrate(200);</script>`,
		`<script>const {navigator} = foo; navigator.vibrate(200)</script>`,
		`<script>const [navigator] = foo; navigator.vibrate(200)</script>`,
		// {foo: vibrate} binds navigator.foo, not vibrate.
		`<script>const {foo: vibrate} = navigator; vibrate(200)</script>`,
		`<script>const {vibrate2} = navigator; vibrate2(200)</script>`,
		// Every reassignment form kills the alias.
		`<script>let v = navigator.vibrate; v++; v(200)</script>`,
		`<script>let v = navigator.vibrate; ++v; v(200)</script>`,
		`<script>let v = navigator.vibrate; [v] = [fake]; v(200)</script>`,
		`<script>let v = navigator.vibrate; for (v of [fake]) {} v(200)</script>`,
		`<script>let v = navigator.vibrate; v ??= fake; v(200)</script>`,
		`<script>let v = navigator.vibrate; v &&= fake; v(200)</script>`,
		`<script>let v = navigator.vibrate; v >>>= 1; v(200)</script>`,
	} {
		if got := wave17atHits(body); got != 0 {
			t.Errorf("inert/dead-alias hits=%d want 0: %q", got, body)
		}
	}
	// Comparison/logical reads do not kill the alias.
	for _, body := range []string{
		`<script>const v = navigator.vibrate; if (v == fake || v >= 1) {} v(200)</script>`,
		`<script>const v = navigator.vibrate; const w = v ?? fake; v(200)</script>`,
	} {
		if got := wave17atHits(body); got != 1 {
			t.Errorf("read-only alias hits=%d want 1: %q", got, body)
		}
	}
}

func TestWave17atAggregationNormalisation(t *testing.T) {
	body := `<script>navigator.vibrate(200)</script>`
	mk := func(id, method string) models.Exchange {
		e := ex("https://app.example.test/x", body)
		e.IdentityLabel, e.Method = id, method
		return e
	}
	out := Analyze([]models.Exchange{
		mk("alice\u2028FAKE", "G\u00a0ET"),
		mk("alice", "GET\u202e"),
	})
	if len(out) != 1 || out[0].Method != "GET" || out[0].Hits != 2 ||
		!reflect.DeepEqual(out[0].Identities, []string{"alice"}) ||
		strings.Contains(out[0].Detail(), "FAKE") {
		t.Fatalf("unicode padding must aggregate: %+v", out)
	}
}
