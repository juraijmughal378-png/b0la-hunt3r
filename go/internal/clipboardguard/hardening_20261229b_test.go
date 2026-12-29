package clipboardguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second pass 2026-12-29: a named frame window
// (frames.myFrame / window.frames['myFrame']) is a
// Window object exactly as frames[0] is, and
// Reflect.get(obj, 'prop') is obj.prop. A shadowed
// frames/Reflect binding or a member lookalike
// (foo.frames, foo.Reflect) stays inert.

func h29bVerdicts(body string) map[string]int {
	got := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestHardening20261229bNamedFrameAndReflectGet(t *testing.T) {
	for _, body := range []string{
		`<script>frames.myFrame.navigator.clipboard.readText()</script>`,
		`<script>window.frames['myFrame'].navigator.clipboard.readText()</script>`,
		`<script>Reflect.get(navigator, 'clipboard').readText()</script>`,
		`<script>Reflect.get(window, 'navigator').clipboard.readText()</script>`,
	} {
		if got := h29bVerdicts(body); got[VerdictRead] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>foo.frames.myFrame.navigator.clipboard.readText()</script>`,
		`<script>const Reflect = fake; Reflect.get(navigator, 'clipboard').readText()</script>`,
		`<script>Reflect.get(foo, 'clipboard').readText()</script>`,
	} {
		if got := h29bVerdicts(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}
