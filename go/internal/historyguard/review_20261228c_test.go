package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 third pass: sequence-expression receivers,
// Reflect.get receivers, array-destructured aliases and
// tagged-template invocation are real calls and must
// inventory with the URL still classified; an imported
// history shadows the global, an array-destructuring
// reassignment invalidates an alias, and Reflect.get of
// another property is inert.
func review20261228cVerdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228cLiveShapes(t *testing.T) {
	if got := review20261228cVerdicts(`<script>history.pushState({}, '', 'https://evil.example.test/')</script>`); got[VerdictCrossOriginURL] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<script>(0,history).pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>Reflect.get(window,'history').pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>const [h]=[history]; h.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>const [p]=[history.pushState]; p({}, '', 'https://evil.example.test/')</script>`,
	} {
		if got := review20261228cVerdicts(body); got[VerdictCrossOriginURL] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
	// Tagged-template invocation still calls pushState
	// (URL argument undefined, so the no-URL class).
	if got := review20261228cVerdicts("<script>history.pushState`x`</script>"); got[VerdictNoURL] != 1 {
		t.Errorf("tagged-template pushState: %v", got)
	}
}

func TestReview20261228cInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>import history from 'x'; history.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>import {y as history} from 'x'; history.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>let h=history; [h]=[{}]; h.pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>Reflect.get(window,'banana').pushState({}, '', 'https://evil.example.test/')</script>`,
		`<script>const [h]=[foo.history]; h.pushState({}, '', 'https://evil.example.test/')</script>`,
	} {
		if got := review20261228cVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}
