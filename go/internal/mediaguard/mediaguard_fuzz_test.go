package mediaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/watch", "<video autoplay src=\"http://media.example.test/v.mp4\"><track src=\"http://media.example.test/c.vtt\"></video>", 200)
	f.Add("https://app.example.test/listen", "<audio autoplay muted src=\"/a.mp3\"></audio>", 200)
	f.Add("http://app.example.test/watch", "<video src=\"//cdn.example.test/v.mp4\"></video>", 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictHTTPMediaSource:   true,
			VerdictHTTPTrack:         true,
			VerdictAutoplayWithSound: true,
			VerdictCrossOriginMedia:  true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
