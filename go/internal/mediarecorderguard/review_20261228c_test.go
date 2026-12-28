package mediarecorderguard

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
	if got := review20261228cVerdicts(`<script>MediaRecorder.isTypeSupported('x')</script>`); got[VerdictIsTypeSupported] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<script>(0,MediaRecorder).isTypeSupported('x')</script>`,
		`<script>Reflect.get(window,'MediaRecorder').isTypeSupported('x')</script>`,
		`<script>const [R]=[MediaRecorder]; R.isTypeSupported('x')</script>`,
		"<script>MediaRecorder.isTypeSupported`x`</script>",
	} {
		if got := review20261228cVerdicts(body); got[VerdictIsTypeSupported] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228cInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>import MediaRecorder from 'x'; MediaRecorder.isTypeSupported('x')</script>`,
		`<script>import {y as MediaRecorder} from 'x'; MediaRecorder.isTypeSupported('x')</script>`,
		`<script>let R=MediaRecorder; [R]=[{}]; R.isTypeSupported('x')</script>`,
		`<script>Reflect.get(window,'banana').isTypeSupported('x')</script>`,
		`<script>const [R]=[fake.MediaRecorder]; R.isTypeSupported('x')</script>`,
	} {
		if got := review20261228cVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}

func TestReview20261228cConstructorShapes(t *testing.T) {
	if got := review20261228cVerdicts(`<script>new MediaRecorder(s)</script>`); got[VerdictRecorder] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<script>new (0,MediaRecorder)(s)</script>`,
		`<script>new (Reflect.get(window,'MediaRecorder'))(s)</script>`,
		`<script>const [R]=[MediaRecorder]; new R(s)</script>`,
	} {
		if got := review20261228cVerdicts(body); got[VerdictRecorder] != 1 {
			t.Errorf("live constructor %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>import MediaRecorder from 'x'; new MediaRecorder(s)</script>`,
		`<script>let R=MediaRecorder; [R]=[{}]; new R(s)</script>`,
		`<script>const [R]=[fake.MediaRecorder]; new R(s)</script>`,
	} {
		if got := review20261228cVerdicts(body); len(got) != 0 {
			t.Errorf("inert constructor flagged %q: %v", body, got)
		}
	}
}
