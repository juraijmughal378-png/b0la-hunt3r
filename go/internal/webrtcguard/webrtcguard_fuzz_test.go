package webrtcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/call", "new RTCPeerConnection({iceServers:[{urls:\"turn:turn.example.test\", credential:\"example\"}]});", 200)
	f.Add("https://app.example.test/call", "const cfg = {iceServers:[{urls:\"stun:stun.example.test:19302\"}]};", 200)
	f.Add("https://app.example.test/call", "const signalingUrl = \"ws://signal.example.test/rtc\";", 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictTURNCredentials:    true,
			VerdictCleartextSignaling: true,
			VerdictSTUNServer:         true,
			VerdictTURNServer:         true,
			VerdictPeerConnection:     true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
