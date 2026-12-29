package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29c: string-eval forms, Reflect.get, a
// constructor alias chain and named frames all construct
// the same worker as new window.Worker. None was
// recognised, so a loud http cross-origin worker spelled
// any of these ways hid.
func TestWorkerguard20261229cStringEvalReflectFrames(t *testing.T) {
	inner := `new Worker("http://cdn.other.test/w.js")`
	loud := []string{
		`<script>eval('` + inner + `')</script>`,
		`<script>new Function('` + inner + `')()</script>`,
		`<script>setTimeout('` + inner + `',0)</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>new (Reflect.get(window,"Worker"))("http://cdn.other.test/w.js")</script>`,
		`<script>const R=Reflect;new (R.get(globalThis,'Wor'+'ker'))("http://cdn.other.test/w.js")</script>`,
		`<script>const g=Reflect.get;new (g(window,"Worker"))("http://cdn.other.test/w.js")</script>`,
		`<script>const C=Worker;const D=C;new D("http://cdn.other.test/w.js")</script>`,
		`<script>const {Worker:C}=window;new C("http://cdn.other.test/w.js")</script>`,
		`<script>new window.frames.ad.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>new frames['ad'].Worker("http://cdn.other.test/w.js")</script>`,
		`<script>new parent.Worker("http://cdn.other.test/w.js")</script>`,
		// Positive control: the plain spelling.
		`<script>new window.Worker("http://cdn.other.test/w.js")</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud ||
			!verdicts(entries)[VerdictCrossOriginScript].Loud {
			t.Errorf("body %s entries = %+v, want loud http+cross-origin", body, entries)
		}
	}
	for _, body := range []string{
		`<script>function eval(s){}eval('` + inner + `')</script>`,
		`<script>obj.eval('` + inner + `')</script>`,
		`<script>new (Reflect.get(obj,"Worker"))("http://cdn.other.test/w.js")</script>`,
		`<script>const s='` + inner + `';</script>`,
		`<script>const frames={};new frames.ad.Worker("http://cdn.other.test/w.js")</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
