package indexeddbguard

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
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestHardening20261229bNamedFrameAndReflectGet(t *testing.T) {
	for _, body := range []string{
		`<script>frames.myFrame.indexedDB.open('db')</script>`,
		`<script>window.frames['myFrame'].indexedDB.open('db')</script>`,
		`<script>const {indexedDB: db} = frames.myFrame; db.open('db')</script>`,
	} {
		if got := h29bVerdicts(body); got[VerdictOpen] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>foo.frames.myFrame.indexedDB.open('db')</script>`,
		`<script>let frames = {myFrame: {indexedDB: {open(){}}}}; frames.myFrame.indexedDB.open('db')</script>`,
		`<script>frames.myFrame.banana.open('db')</script>`,
	} {
		if got := h29bVerdicts(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}
