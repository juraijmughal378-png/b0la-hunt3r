package webrtcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29c: string-eval forms, Reflect.get, a
// constructor alias chain and named frames all construct
// the same peer connection as new
// window.RTCPeerConnection. The TURN credential literal
// was still inventoried, but the construction itself was
// missed.
func TestWebrtcguard20261229cStringEvalReflectFrames(t *testing.T) {
	cfg := `({iceServers:[{urls:"turn:turn.example.test:3478",username:"u",credential:"s3cr3t"}]})`
	inner := `new RTCPeerConnection` + cfg
	live := []string{
		`<script>eval('` + inner + `')</script>`,
		`<script>new Function('` + inner + `')()</script>`,
		`<script>setTimeout('` + inner + `',0)</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>new (Reflect.get(window,"RTCPeerConnection"))` + cfg + `</script>`,
		`<script>const R=Reflect;new (R.get(globalThis,'RTC'+'PeerConnection'))` + cfg + `</script>`,
		`<script>const g=Reflect.get;new (g(window,"RTCPeerConnection"))` + cfg + `</script>`,
		`<script>const C=RTCPeerConnection;const D=C;new D` + cfg + `</script>`,
		`<script>const {RTCPeerConnection:C}=window;new C` + cfg + `</script>`,
		`<script>new window.frames.ad.RTCPeerConnection` + cfg + `</script>`,
		`<script>new frames['ad'].RTCPeerConnection` + cfg + `</script>`,
		`<script>new opener.RTCPeerConnection` + cfg + `</script>`,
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
	// Controls: no peer-connection construction is claimed
	// for a shadowed eval, a non-global eval/Reflect.get/
	// frames owner, or a merely quoted call. (The TURN
	// credential literal is inventoried on its own terms
	// either way, as before.)
	for _, body := range []string{
		`<script>function eval(s){}eval('` + inner + `')</script>`,
		`<script>obj.eval('` + inner + `')</script>`,
		`<script>new (Reflect.get(obj,"RTCPeerConnection"))` + cfg + `</script>`,
		`<script>const s='` + inner + `';</script>`,
		`<script>const frames={};new frames.ad.RTCPeerConnection` + cfg + `</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/call", body)})
		if _, ok := verdicts(entries)[VerdictPeerConnection]; ok {
			t.Errorf("body %s entries = %+v, want no peer-connection", body, entries)
		}
	}
}
