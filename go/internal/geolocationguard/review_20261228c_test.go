package geolocationguard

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
	if got := review20261228cVerdicts(`<script>navigator.geolocation.getCurrentPosition(f)</script>`); got[VerdictGetPosition] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<script>(0,navigator.geolocation).getCurrentPosition(f)</script>`,
		`<script>Reflect.get(navigator,'geolocation').getCurrentPosition(f)</script>`,
		`<script>const [g]=[navigator.geolocation]; g.getCurrentPosition(f)</script>`,
		"<script>navigator.geolocation.getCurrentPosition`x`</script>",
		`<script>const [m]=[navigator.geolocation.getCurrentPosition]; m(f)</script>`,
	} {
		if got := review20261228cVerdicts(body); got[VerdictGetPosition] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228cInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>import navigator from 'x'; navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>import {y as navigator} from 'x'; navigator.geolocation.getCurrentPosition(f)</script>`,
		`<script>let g=navigator.geolocation; [g]=[{}]; g.getCurrentPosition(f)</script>`,
		`<script>Reflect.get(navigator,'banana').getCurrentPosition(f)</script>`,
		`<script>Reflect.get(fake,'geolocation').getCurrentPosition(f)</script>`,
		`<script>const [g]=[fake.geolocation]; g.getCurrentPosition(f)</script>`,
	} {
		if got := review20261228cVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}
