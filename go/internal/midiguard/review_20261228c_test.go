package midiguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 third pass: sequence-expression receivers,
// Reflect.get receivers, array-destructured aliases and
// tagged-template invocation are real calls and must
// inventory; an imported binding shadows the global, an
// array-destructuring reassignment invalidates an alias,
// and Reflect.get of another property/object is inert.
func review20261228cVerdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228cLiveShapes(t *testing.T) {
	if got := review20261228cVerdicts(`<script>navigator.requestMIDIAccess()</script>`); got[VerdictRequestAccess] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<script>(0,navigator).requestMIDIAccess()</script>`,
		`<script>Reflect.get(navigator,'requestMIDIAccess').call(navigator)</script>`,
		`<script>const [n]=[navigator]; n.requestMIDIAccess()</script>`,
		"<script>navigator.requestMIDIAccess`x`</script>",
		`<script>const [req]=[navigator.requestMIDIAccess]; req()</script>`,
	} {
		if got := review20261228cVerdicts(body); got[VerdictRequestAccess] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228cInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>import navigator from 'x'; navigator.requestMIDIAccess()</script>`,
		`<script>import {y as navigator} from 'x'; navigator.requestMIDIAccess()</script>`,
		`<script>let req=navigator.requestMIDIAccess; [req]=[{}]; req()</script>`,
		`<script>Reflect.get(navigator,'banana').call(navigator)</script>`,
		`<script>const [n]=[fake]; n.requestMIDIAccess()</script>`,
	} {
		if got := review20261228cVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}
