package storageguard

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
		`<script>frames.myFrame.localStorage.setItem('auth_token', v)</script>`,
		`<script>window.frames['myFrame'].localStorage.setItem('auth_token', v)</script>`,
		`<script>const {localStorage: ls} = frames.myFrame; ls.setItem('auth_token', v)</script>`,
		`<script>Reflect.get(window, 'localStorage').setItem('auth_token', v)</script>`,
		`<script>Reflect.get(window, 'local' + 'Storage').setItem('auth_token', v)</script>`,
		`<script>const ls = Reflect.get(window, 'localStorage'); ls.setItem('auth_token', v)</script>`,
	} {
		if got := h29bVerdicts(body); got[VerdictLocalSensitiveKey] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>foo.frames.myFrame.localStorage.setItem('auth_token', v)</script>`,
		`<script>let frames = {myFrame: {localStorage: {setItem(){}}}}; frames.myFrame.localStorage.setItem('auth_token', v)</script>`,
		`<script>const Reflect = fake; Reflect.get(window, 'localStorage').setItem('auth_token', v)</script>`,
		`<script>foo.Reflect.get(window, 'localStorage').setItem('auth_token', v)</script>`,
		`<script>Reflect.get(foo, 'localStorage').setItem('auth_token', v)</script>`,
		`<script>Reflect.get(window, 'theme').setItem('auth_token', v)</script>`,
	} {
		if got := h29bVerdicts(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}
