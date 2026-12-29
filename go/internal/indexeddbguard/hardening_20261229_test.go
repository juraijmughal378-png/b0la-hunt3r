package indexeddbguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: frame windows (top / parent /
// frames / opener, indexed frame windows and chains
// through them) and document.defaultView are Window
// objects, so their indexedDB is the origin's factory —
// the same shapes storageguard already inventories for
// localStorage. A locally shadowed frame name, or a
// member lookalike (foo.top), stays inert.

func h29Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestHardening20261229FrameQualifiers(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>top.indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>parent.indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>frames.indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>frames[0].indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>window[0].indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>opener.indexedDB.deleteDatabase('db')</script>`, VerdictDelete},
		{`<script>window.top.indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>frames[0].top.indexedDB.databases()</script>`, VerdictDatabases},
		{`<script>document.defaultView.indexedDB.open('db')</script>`, VerdictOpen},
		{`<script>const idb = top.indexedDB; idb.open('db')</script>`, VerdictOpen},
		{`<script>const {indexedDB: idb} = top; idb.open('db')</script>`, VerdictOpen},
		{`<script>const {indexedDB: idb} = frames[0]; idb.open('db')</script>`, VerdictOpen},
		{`<script>top.indexedDB.open.bind(top.indexedDB)('db')</script>`, VerdictOpen},
		{`<script>indexedDB.open('db')</script>`, VerdictOpen},
	}
	for _, c := range cases {
		if got := h29Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	// The insecure-context verdict applies through a
	// frame qualifier too.
	if got := h29Verdicts(`<script>top.indexedDB.open('db')</script>`,
		"http://app.example.test/x"); got[VerdictInsecureContext] == 0 {
		t.Errorf("frame shape on http not loud: %v", got)
	}
}

func TestHardening20261229FrameLookalikesInert(t *testing.T) {
	inert := []string{
		`<script>foo.top.indexedDB.open('db')</script>`,
		`<script>foo.frames[0].indexedDB.open('db')</script>`,
		`<script>mytop.indexedDB.open('db')</script>`,
		`<script>let top = {indexedDB: {open(){}}}; top.indexedDB.open('db')</script>`,
		`<script>function f(parent) { parent.indexedDB.open('db'); }</script>`,
		`<script>const document = {defaultView: {indexedDB: {open(){}}}}; document.defaultView.indexedDB.open('db')</script>`,
		`<script>const {indexedDB: idb} = foo; idb.open('db')</script>`,
	}
	for _, body := range inert {
		if got := h29Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
	// Positive control: window.top is the real frame
	// window even when the bare name top is shadowed.
	got := h29Verdicts(
		`<script>let top = {}; window.top.indexedDB.open('db')</script>`,
		"https://app.example.test/x")
	if got[VerdictOpen] == 0 {
		t.Errorf("window.top past shadow missed: %v", got)
	}
}
