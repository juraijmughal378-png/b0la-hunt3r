package captchaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 wave5: the replay key was the token hash
// alone, so one submission of a token value on each of
// two origins read as replay on both — two loud entries
// with Hits=1 each. A captcha token is bound to the
// sitekey/hostname it was issued for; reuse across
// origins is not evidence either origin fails to enforce
// single-use (wave15 already treats origins as separate
// evidence). Replay must be judged within one origin.
func TestReview30CrossOriginTokenNotReplay(t *testing.T) {
	body := "g-recaptcha-response=FAKE-TOKEN-30-AAAA"
	mk := func(rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "POST",
			URL: rawURL, Status: 200, RequestBody: body,
			ResponseBody: `{"ok":true}`}
	}
	for _, pair := range [][2]string{
		{"https://a.example.test/login", "https://b.example.test/login"},
		{"https://a.example.test/login", "http://a.example.test/login"},
	} {
		entries := Analyze([]models.Exchange{mk(pair[0]), mk(pair[1])})
		if _, ok := verdicts(entries)[VerdictTokenReplayedShape]; ok {
			t.Errorf("cross-origin %v fabricated replay: %+v", pair, entries)
		}
	}
	// Positive controls: same origin still replays, and
	// spellings of one origin (percent-encoded host,
	// trailing dot, default port) still pool.
	entries := Analyze([]models.Exchange{
		mk("https://app.example.test/login"),
		mk("https://%61pp.example.test.:0443/login"),
	})
	e, ok := verdicts(entries)[VerdictTokenReplayedShape]
	if !ok || e.Hits != 2 || !e.Loud {
		t.Fatalf("same-origin replay lost: %+v", entries)
	}
}
