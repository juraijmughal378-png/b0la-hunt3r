package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 second pass: extracted pushState (alias,
// destructure, bind/call/Reflect/indirect/parenthesised),
// chained and non-first-destructured history aliases must
// inventory with the URL still classified; destructured
// shadowing, invalidated aliases and a ternary value named
// like a sensitive key must stay inert.
func review20261228bVerdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228bLiveShapes(t *testing.T) {
	for _, body := range []string{
		`<script>history.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>const p = history.pushState; p({}, '', 'https://evil.example.test/')</script>`,
		`<script>const {pushState: p} = history; p({}, '', 'https://evil.example.test/')</script>`,
		`<script>const {history: {pushState: p}} = window; p({}, '', 'https://evil.example.test/')</script>`,
		`<script>const p = history.pushState.bind(history); p({}, '', 'https://evil.example.test/')</script>`,
		`<script>history.pushState.call(history, {}, '', 'https://evil.example.test/')</script>`,
		`<script>Reflect.apply(history.pushState, history, [{}, '', 'https://evil.example.test/'])</script>`,
		`<script>(0, history.pushState)({}, '', 'https://evil.example.test/')</script>`,
		`<script>(history).pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>(window.history).pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>const h = history; const h2 = h; h2.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>const {foo, history: h} = window; h.pushState({}, '', 'https://evil.example.test/')</script>`,
	} {
		if got := review20261228bVerdicts(body); got[VerdictCrossOriginURL] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228bInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>const {history} = foo; history.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>let h = history; h++; h.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>let p = history.pushState; p = foo; p({}, '', 'https://evil.example.test/')</script>`,
		`<script>p({}, '', 'https://evil.example.test/'); const p = history.pushState</script>`,
		`<script>const {pushState: p} = foo; p({}, '', 'https://evil.example.test/')</script>`,
	} {
		if got := review20261228bVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
	// A ternary value is not a state key.
	got := review20261228bVerdicts(`<script>history.pushState({a: x ? token : y}, '', '/next')</script>`)
	if got[VerdictSensitiveStateKey] != 0 || got[VerdictSameOriginURL] != 1 {
		t.Errorf("ternary value read as state key: %v", got)
	}
	// A real sensitive key still flags.
	got = review20261228bVerdicts(`<script>history.pushState({a: 1, token: y}, '', '/next')</script>`)
	if got[VerdictSensitiveStateKey] != 1 {
		t.Errorf("sensitive key missed: %v", got)
	}
}
