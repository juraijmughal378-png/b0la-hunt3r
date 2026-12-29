package opfsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: frame windows (top / parent /
// frames / opener, indexed frame windows, chains) and
// document.defaultView are Window objects, so their
// navigator.storage is the origin's OPFS entry point; a
// navigator alias or destructured navigator reaches the
// same shape, and .bind spellings are the same call. A
// locally shadowed navigator is not the global one,
// while window.navigator stays live past the shadow.

func h29Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestHardening20261229FrameAndNavigatorAlias(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>top.navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>parent.navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>frames[0].navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>opener.navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>window.top.navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>document.defaultView.navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>const n = navigator; n.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>const n = window.navigator; n.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>const {navigator: n} = window; n.storage.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>const {storage: s} = top.navigator; s.getDirectory()</script>`, VerdictGetDirectory},
		{`<script>navigator.storage.getDirectory.bind(navigator.storage)()</script>`, VerdictGetDirectory},
		{`<script>h.createSyncAccessHandle.bind(h)()</script>`, VerdictSyncHandle},
		{`<script>navigator.storage.getDirectory()</script>`, VerdictGetDirectory},
	}
	for _, c := range cases {
		if got := h29Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	if got := h29Verdicts(`<script>top.navigator.storage.getDirectory()</script>`,
		"http://app.example.test/x"); got[VerdictInsecureContext] == 0 {
		t.Errorf("frame shape on http not loud: %v", got)
	}
}

func TestHardening20261229ShadowAndLookalikesInert(t *testing.T) {
	inert := []string{
		`<script>const navigator = {storage: {getDirectory(){}}}; navigator.storage.getDirectory()</script>`,
		`<script>function f(navigator) { navigator.storage.getDirectory(); }</script>`,
		`<script type="module">import navigator from "x"; navigator.storage.getDirectory()</script>`,
		`<script>let top = {navigator: {storage: {getDirectory(){}}}}; top.navigator.storage.getDirectory()</script>`,
		`<script>foo.top.navigator.storage.getDirectory()</script>`,
		`<script>foo.navigator.storage.getDirectory()</script>`,
		`<script>n.storage.getDirectory(); const n = navigator;</script>`,
		`<script>let n = navigator; n = other; n.storage.getDirectory()</script>`,
		`<script>const n = foo.navigator; n.storage.getDirectory()</script>`,
	}
	for _, body := range inert {
		if got := h29Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
	// Positive controls: qualified spelling past a bare
	// shadow, and an alias use before reassignment.
	got := h29Verdicts(
		`<script>const navigator = {}; window.navigator.storage.getDirectory()</script>`,
		"https://app.example.test/x")
	if got[VerdictGetDirectory] == 0 {
		t.Errorf("window.navigator past shadow missed: %v", got)
	}
	got = h29Verdicts(
		`<script>let n = navigator; n.storage.getDirectory(); n = other; n.storage.getDirectory()</script>`,
		"https://app.example.test/x")
	if got[VerdictGetDirectory] != 1 {
		t.Errorf("navigator alias before/after reassignment: %v", got)
	}
}
