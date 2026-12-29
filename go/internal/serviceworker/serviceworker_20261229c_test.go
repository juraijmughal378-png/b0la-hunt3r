package serviceworker

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29c: string-eval forms, Reflect.get (including
// nested), a serviceWorker alias chain and named frames
// all reach the same navigator.serviceWorker.register as
// the plain spelling. None was recognised, so a loud
// http registration spelled any of these ways was missed.
func TestServiceworker20261229cStringEvalReflectFrames(t *testing.T) {
	inner := `navigator.serviceWorker.register("http://app.example.test/sw.js")`
	loud := []string{
		`<script>eval('` + inner + `')</script>`,
		`<script>new Function('` + inner + `')()</script>`,
		`<script>setTimeout('` + inner + `',0)</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>Reflect.get(Reflect.get(window,"navigator"),"serviceWorker").register('http://app.example.test/sw.js')</script>`,
		`<script>const R=Reflect;R.get(navigator,'service'+'Worker').register('http://app.example.test/sw.js')</script>`,
		`<script>const g=Reflect.get;g(navigator,"serviceWorker").register('http://app.example.test/sw.js')</script>`,
		`<script>const sw=navigator.serviceWorker;const sw2=sw;sw2.register('http://app.example.test/sw.js')</script>`,
		`<script>const {serviceWorker:sw}=navigator;sw.register('http://app.example.test/sw.js')</script>`,
		`<script>window.frames.ad.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>frames['ad'].navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>parent.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		// Positive control: the plain spelling.
		`<script>window.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/page", body)})
		e, ok := verdicts(entries)[VerdictHTTPScript]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud http script", body, entries)
		}
	}
	for _, body := range []string{
		`<script>function eval(s){}eval('` + inner + `')</script>`,
		`<script>obj.eval('` + inner + `')</script>`,
		`<script>Reflect.get(obj,"serviceWorker").register('http://app.example.test/sw.js')</script>`,
		`<script>const s='` + inner + `';</script>`,
		`<script>const frames={};frames.ad.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/page", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
