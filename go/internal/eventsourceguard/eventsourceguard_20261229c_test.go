package eventsourceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29c: string-eval forms, Reflect.get, a
// constructor alias chain and named frames all open the
// same stream as new window.EventSource. None was
// recognised, so a credentialed cross-origin stream
// spelled any of these ways was missed.
func TestEventsourceguard20261229cStringEvalReflectFrames(t *testing.T) {
	inner := `new EventSource("https://api.other.example.test/s",{withCredentials:true})`
	loud := []string{
		`<script>eval('` + inner + `')</script>`,
		`<script>new Function('` + inner + `')()</script>`,
		`<script>setTimeout('` + inner + `',0)</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>new (Reflect.get(window,"EventSource"))("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const R=Reflect;new (R.get(globalThis,'Event'+'Source'))("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const g=Reflect.get;new (g(window,"EventSource"))("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const C=EventSource;const D=C;new D("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const {EventSource:C}=window;new C("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>new window.frames.ad.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>new frames['ad'].EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>new parent.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		// Positive control: the plain spelling.
		`<script>new window.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/feed", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud credentialed cross-origin", body, entries)
		}
	}
	for _, body := range []string{
		`<script>function eval(s){}eval('` + inner + `')</script>`,
		`<script>obj.eval('` + inner + `')</script>`,
		`<script>new (Reflect.get(obj,"EventSource"))("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const s='` + inner + `';</script>`,
		`<script>const frames={};new frames.ad.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/feed", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
