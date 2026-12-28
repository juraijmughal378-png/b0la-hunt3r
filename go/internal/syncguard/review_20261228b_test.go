package syncguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: frame qualifiers reach the same
// navigator/SyncManager as window./top./parent. —
// frames[0].navigator, opener.navigator, window.top.…,
// top[0][1].… — but only the single-segment global
// qualifiers were recognised, so a registration taken
// through a frame (and the manager/feature shapes on a
// frame) produced no entry at all.
func TestReview20261228bFrameQualifiers(t *testing.T) {
	mk := func(rawURL, body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: rawURL, ResponseBody: body,
		}})
	}
	for _, qual := range []string{
		"frames", "frames[0]", "opener", "window.top",
		"window.frames[0]", "top[0][1]", "parent.frames[0]",
		"opener.top",
	} {
		body := `<script>const r=await ` + qual +
			`.navigator.serviceWorker.ready;r.sync.register('x')</script>`
		got := mk("https://app.example.test/x", body)
		if len(got) != 1 || got[0].Verdict != VerdictRegister || got[0].Loud {
			t.Errorf("%s quiet: %+v, want one quiet register", qual, got)
		}
		got = mk("http://app.example.test/x", body)
		if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
			t.Errorf("%s loud: %+v, want loud insecure-context", qual, got)
		}
	}
	// Direct chain, then-callback, periodic and manager /
	// feature shapes through a frame.
	for name, tc := range map[string]struct{ body, verdict string }{
		"direct": {`<script>(await frames[0].navigator.serviceWorker.ready)` +
			`.sync.register('x')</script>`, VerdictRegister},
		"then": {`<script>opener.navigator.serviceWorker.ready` +
			`.then(r=>r.periodicSync.register('x'))</script>`,
			VerdictPeriodicRegister},
		"manager":  {`<script>if(frames[0].SyncManager){}</script>`, VerdictManager},
		"periodic": {`<script>if(opener.PeriodicSyncManager){}</script>`, VerdictPeriodicRegister},
		"feature":  {`<script>if('SyncManager' in frames[0]){}</script>`, VerdictManager},
		"feature top": {`<script>if('PeriodicSyncManager' in window.top){}</script>`,
			VerdictPeriodicRegister},
	} {
		got := mk("https://app.example.test/x", tc.body)
		found := false
		for _, e := range got {
			if e.Verdict == tc.verdict && !e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %+v, want quiet %s", name, got, tc.verdict)
		}
	}
	// Destructuring the manager off a frame is the
	// platform interface, not a shadow of it.
	got := mk("https://app.example.test/x",
		`<script>const {SyncManager}=frames[0];if(SyncManager){}</script>`)
	found := false
	for _, e := range got {
		if e.Verdict == VerdictManager {
			found = true
		}
	}
	if !found {
		t.Errorf("destructured frame manager: %+v, want manager entry", got)
	}
	// Positive controls: the plain shapes still fire.
	got = mk("https://app.example.test/x",
		`<script>const r=await navigator.serviceWorker.ready;r.sync.register('x')</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictRegister || got[0].Loud {
		t.Fatalf("quiet control: %+v", got)
	}
	got = mk("http://app.example.test/x",
		`<script>const r=await window.navigator.serviceWorker.ready;r.sync.register('x')</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
		t.Fatalf("loud control: %+v", got)
	}
	// Lookalikes stay inert.
	for _, body := range []string{
		`<script>const r=await foo.frames[0].navigator.serviceWorker.ready;r.sync.register('x')</script>`,
		`<script>const r=await myframes[0].navigator.serviceWorker.ready;r.sync.register('x')</script>`,
		`<script>const r=await foo.opener.navigator.serviceWorker.ready;r.sync.register('x')</script>`,
		`<script>const r=await frames[0].foo.navigator.serviceWorker.ready;r.sync.register('x')</script>`,
		`<script>if(foo.frames[0].SyncManager){}</script>`,
		`<script>if('SyncManager' in foo.frames[0]){}</script>`,
		`<script>if('SyncManager' in framesx){}</script>`,
	} {
		if got := mk("https://app.example.test/x", body); len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", body, got)
		}
	}
}
