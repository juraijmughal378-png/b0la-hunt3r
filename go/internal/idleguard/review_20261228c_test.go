package idleguard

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
	if got := review20261228cVerdicts(`<script>IdleDetector.requestPermission()</script>`); got[VerdictPermission] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<script>(0,IdleDetector).requestPermission()</script>`,
		`<script>Reflect.get(window,'IdleDetector').requestPermission()</script>`,
		`<script>const [D]=[IdleDetector]; D.requestPermission()</script>`,
		"<script>IdleDetector.requestPermission`x`</script>",
		`<script>const [rp]=[IdleDetector.requestPermission]; rp()</script>`,
	} {
		if got := review20261228cVerdicts(body); got[VerdictPermission] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228cInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>import IdleDetector from 'x'; IdleDetector.requestPermission()</script>`,
		`<script>import {y as IdleDetector} from 'x'; IdleDetector.requestPermission()</script>`,
		`<script>let D=IdleDetector; [D]=[{}]; D.requestPermission()</script>`,
		`<script>Reflect.get(window,'banana').requestPermission()</script>`,
		`<script>const [D]=[fake.IdleDetector]; D.requestPermission()</script>`,
	} {
		if got := review20261228cVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}
