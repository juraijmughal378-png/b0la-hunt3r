package speechguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a recorded page URL spelled the
// way a browser reads it must be judged as that page.
// For a special scheme the authority is implied even
// without slashes ("https:app.example.test/x" and
// "https:/app.example.test/x" are
// https://app.example.test/x) and backslashes read as
// slashes. Go's parser leaves the host empty for all
// of these, so the page was skipped entirely — a loud
// http page spelled that way never fired.
func TestReview20261228bBrowserSpelledPage(t *testing.T) {
	body := `<script>new SpeechRecognition()</script>`
	mk := func(rawURL string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: rawURL, ResponseBody: body,
		}})
	}
	for _, pageURL := range []string{
		"https:app.example.test/dashboard",
		"https:/app.example.test/dashboard",
		"https:\\\\app.example.test\\dashboard",
		"HTTPS:app.example.test/dashboard",
		"https://app.example.test\\dashboard",
	} {
		got := mk(pageURL)
		if len(got) != 1 || got[0].Verdict != VerdictRecognition ||
			got[0].Loud || got[0].Template != "/dashboard" {
			t.Errorf("browser-spelled page %q: %+v, want quiet recognition /dashboard",
				pageURL, got)
		}
	}
	// The same spellings over http are the loud verdict.
	for _, pageURL := range []string{
		"http:app.example.test/dashboard",
		"http:/app.example.test/dashboard",
		"http:\\\\app.example.test\\dashboard",
	} {
		got := mk(pageURL)
		if len(got) != 1 || got[0].Verdict != VerdictInsecureContext ||
			!got[0].Loud || got[0].Template != "/dashboard" {
			t.Errorf("browser-spelled http page %q: %+v, want loud insecure /dashboard",
				pageURL, got)
		}
	}
	// Browser spellings aggregate with the plain spelling.
	got := Analyze([]models.Exchange{
		ex("https:app.example.test/dashboard", body),
		ex("https:\\\\app.example.test\\dashboard", body),
		ex("https://app.example.test/dashboard", body),
	})
	if len(got) != 1 || got[0].Hits != 3 {
		t.Errorf("browser spellings split: %+v, want 1 entry / 3 hits", got)
	}
	// Positive controls: plain https quiet, plain http
	// loud, and a browser-spelled loopback http page is
	// still a secure context (quiet, not loud).
	got = mk("https://app.example.test/dashboard")
	if len(got) != 1 || got[0].Verdict != VerdictRecognition || got[0].Loud {
		t.Errorf("quiet control: %+v", got)
	}
	got = mk("http://app.example.test/dashboard")
	if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
	got = mk("http:localhost/dashboard")
	if len(got) != 1 || got[0].Verdict != VerdictRecognition || got[0].Loud {
		t.Errorf("loopback control: %+v, want quiet recognition", got)
	}
	// Synthesis on a browser-spelled page counts too.
	got = Analyze([]models.Exchange{ex(
		"https:app.example.test/dashboard",
		`<script>speechSynthesis.speak(u)</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictSynthesis || got[0].Loud {
		t.Errorf("synthesis on browser-spelled page: %+v", got)
	}
	// Lookalikes stay silent: a non-special scheme and a
	// hostless relative path are not pages.
	for _, pageURL := range []string{
		"javascript:app.example.test/dashboard",
		"/dashboard",
	} {
		if got := mk(pageURL); len(got) != 0 {
			t.Errorf("lookalike page %q: %+v, want none", pageURL, got)
		}
	}
}
