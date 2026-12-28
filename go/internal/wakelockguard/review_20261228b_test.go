package wakelockguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a recorded page URL spelled the way
// a browser reads it — "http:app.example.test/x" (special
// scheme, authority implied), backslashes as slashes, or a
// tab inside the scheme ("htt\tp://…", tabs are stripped
// by the URL parser) — was dropped instead of being read
// as the http page it is, losing the loud verdict (parity
// with serviceworker's browser-spelled page rule).
func TestReview20261228bBrowserSpelledPage(t *testing.T) {
	mk := func(url string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url,
			ResponseBody: `<script>navigator.wakeLock.request('screen')</script>`}
	}
	for _, pageURL := range []string{
		"http:app.example.test/dashboard",
		"http:/app.example.test/dashboard",
		"http:\\\\app.example.test\\dashboard",
		"htt\tp://app.example.test/dashboard",
		"http\t://app.example.test/dashboard",
		"\thttp://app.example.test/dashboard",
	} {
		got := Analyze([]models.Exchange{mk(pageURL)})
		if len(got) != 1 || got[0].Verdict != VerdictInsecureContext ||
			!got[0].Loud || got[0].Template != "/dashboard" {
			t.Errorf("browser-spelled page %q: %+v, want loud insecure /dashboard",
				pageURL, got)
		}
	}
	// The browser spelling is the same origin as the plain
	// spelling for aggregation.
	got := Analyze([]models.Exchange{
		mk("http:app.example.test/dashboard"),
		mk("htt\tp://app.example.test/dashboard"),
		mk("http://app.example.test/dashboard"),
	})
	if len(got) != 1 || got[0].Hits != 3 {
		t.Errorf("browser spellings split: %+v, want 1 entry / 3 hits", got)
	}
	// Positive controls: https spelling stays quiet, and a
	// browser-spelled loopback http page is a secure
	// context, so it stays quiet too.
	got = Analyze([]models.Exchange{mk("https:app.example.test/dashboard")})
	if len(got) != 1 || got[0].Verdict != VerdictRequest || got[0].Loud {
		t.Errorf("https control: %+v", got)
	}
	got = Analyze([]models.Exchange{mk("htt\tp://localhost/dashboard")})
	if len(got) != 1 || got[0].Verdict != VerdictRequest || got[0].Loud {
		t.Errorf("loopback control: %+v", got)
	}
}
