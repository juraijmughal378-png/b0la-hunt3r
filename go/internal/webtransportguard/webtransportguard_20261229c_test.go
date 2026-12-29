package webtransportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29c: string-eval forms, Reflect.get, a
// constructor alias chain and named frames all open the
// same transport as new window.WebTransport. None was
// recognised.
func TestWebtransportguard20261229cStringEvalReflectFrames(t *testing.T) {
	inner := `new WebTransport("https://app.example.test/wt")`
	live := []string{
		`<script>eval('` + inner + `')</script>`,
		`<script>new Function('` + inner + `')()</script>`,
		`<script>setTimeout('` + inner + `',0)</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>new (Reflect.get(window,"WebTransport"))('https://app.example.test/wt')</script>`,
		`<script>const R=Reflect;new (R.get(globalThis,'Web'+'Transport'))('https://app.example.test/wt')</script>`,
		`<script>const g=Reflect.get;new (g(window,"WebTransport"))('https://app.example.test/wt')</script>`,
		`<script>const C=WebTransport;const D=C;new D('https://app.example.test/wt')</script>`,
		`<script>const {WebTransport:C}=window;new C('https://app.example.test/wt')</script>`,
		`<script>new window.frames.ad.WebTransport('https://app.example.test/wt')</script>`,
		`<script>new frames['ad'].WebTransport('https://app.example.test/wt')</script>`,
		`<script>new opener.WebTransport('https://app.example.test/wt')</script>`,
		// Positive control: the plain spelling.
		`<script>new window.WebTransport('https://app.example.test/wt')</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictConnect || got[0].Hits != 1 {
			t.Errorf("body %s got %+v, want one connect hit", body, got)
		}
	}
	for _, body := range []string{
		`<script>function eval(s){}eval('` + inner + `')</script>`,
		`<script>obj.eval('` + inner + `')</script>`,
		`<script>new (Reflect.get(obj,"WebTransport"))('https://app.example.test/wt')</script>`,
		`<script>const s='` + inner + `';</script>`,
		`<script>const frames={};new frames.ad.WebTransport('https://app.example.test/wt')</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 0 {
			t.Errorf("body %s got %+v, want none", body, got)
		}
	}
}
