package webrtcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: an alias chain through the global object
// itself (const a = window; const b = a;
// new b.RTCPeerConnection(...)) constructs the same peer
// connection as new window.RTCPeerConnection, as does a
// destructured window. The TURN credential literal was
// still inventoried, but the peer-connection construction
// itself was missed.
func TestWebrtcguard20261229bGlobalAliasChain(t *testing.T) {
	cfg := `({iceServers:[{urls:"turn:turn.example.test:3478",username:"u",credential:"s3cr3t"}]})`
	live := []string{
		`<script>const a=window;const b=a;new b.RTCPeerConnection` + cfg + `</script>`,
		`<script>const a=globalThis;new a?.RTCPeerConnection` + cfg + `</script>`,
		`<script>let a;a=self;const b=a;new b['RTC'+'PeerConnection']` + cfg + `</script>`,
		`<script>const {window:a}=globalThis;const b=a;new b.RTCPeerConnection` + cfg + `</script>`,
		`<script>const a=window;a={};a=globalThis;new a.RTCPeerConnection` + cfg + `</script>`,
		// Positive control: the plain spelling.
		`<script>new window.RTCPeerConnection` + cfg + `</script>`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{page("https://app.example.test/call", body)})
		by := verdicts(entries)
		if e, ok := by[VerdictPeerConnection]; !ok || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one peer-connection hit", body, entries)
		}
		if e, ok := by[VerdictTURNCredentials]; !ok || !e.Loud {
			t.Errorf("body %s entries = %+v, want loud TURN credentials", body, entries)
		}
	}
	// Controls: no peer-connection construction is
	// claimed for a non-global object, a reassigned
	// alias, a use before assignment, a shadowed window,
	// or a property sharing the alias name. (The TURN
	// credential literal is inventoried on its own terms
	// either way, as before.)
	for _, body := range []string{
		`<script>const a={};const b=a;new b.RTCPeerConnection` + cfg + `</script>`,
		`<script>const a=window;a={};new a.RTCPeerConnection` + cfg + `</script>`,
		`<script>new b.RTCPeerConnection` + cfg + `;const a=window;const b=a;</script>`,
		`<script>const window={};const a=window;new a.RTCPeerConnection` + cfg + `</script>`,
		`<script>const a=window;new o.a.RTCPeerConnection` + cfg + `</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/call", body)})
		if _, ok := verdicts(entries)[VerdictPeerConnection]; ok {
			t.Errorf("body %s entries = %+v, want no peer-connection", body, entries)
		}
	}
}
