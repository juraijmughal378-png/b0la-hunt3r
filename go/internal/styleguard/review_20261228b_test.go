package styleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a recorded page URL spelled the
// way a browser reads it — "https:app.example.test/x"
// (special scheme, authority implied), a tab inside the
// scheme (the URL parser strips tab/LF/CR anywhere),
// backslash separators, or leading C0/space — was
// dropped (no host in Go's parse) instead of being
// judged as the https page it is, and split aggregation
// from the plain spelling of the same origin.
func TestReview20261228bBrowserSpelledPage(t *testing.T) {
	mk := func(rawURL, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	httpImport := `<style>@import "http://cdn.example.test/x.css";</style>`
	for _, pageURL := range []string{
		"https:app.example.test/dashboard",
		"https:/app.example.test/dashboard",
		"https:\\\\app.example.test\\dashboard",
		"htt\tps://app.example.test/dashboard",
		"https\t://app.example.test/dashboard",
		"\thttps://app.example.test/dashboard",
		" https://app.example.test/dashboard ",
	} {
		got := Analyze([]models.Exchange{mk(pageURL, httpImport)})
		if len(got) != 1 || got[0].Verdict != VerdictHTTPImport ||
			!got[0].Loud || got[0].Template != "/dashboard" {
			t.Errorf("browser-spelled page %q: %+v, want loud http import /dashboard",
				pageURL, got)
		}
	}
	// The scheme is really https: an http url() reference
	// is mixed content (quiet), which only fires on an
	// https page.
	got := Analyze([]models.Exchange{mk("https:app.example.test/dashboard",
		`<style>a{background:url(http://cdn.example.test/x.png)}</style>`)})
	if len(got) != 1 || got[0].Verdict != VerdictHTTPURLInHTTPS || got[0].Loud {
		t.Errorf("mixed content on browser-spelled page: %+v", got)
	}
	// Browser spellings aggregate with the plain spelling
	// of the same origin and template.
	got = Analyze([]models.Exchange{
		mk("https:app.example.test/dashboard", httpImport),
		mk("htt\tps://app.example.test/dashboard", httpImport),
		mk("https://app.example.test/dashboard", httpImport),
	})
	if len(got) != 1 || got[0].Hits != 3 {
		t.Errorf("browser spellings split: %+v, want 1 entry / 3 hits", got)
	}
	// A served stylesheet at a browser-spelled .css URL
	// is still served CSS.
	got = Analyze([]models.Exchange{mk("https:app.example.test/theme.css",
		`@import "https://fonts.example.test/f.css";`)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginImport || got[0].Loud {
		t.Errorf("served css on browser-spelled page: %+v", got)
	}
	// Positive controls: plain page loud, same-origin
	// https import on a browser-spelled page quiet.
	got = Analyze([]models.Exchange{mk(
		"https://app.example.test/dashboard", httpImport)})
	if len(got) != 1 || got[0].Verdict != VerdictHTTPImport || !got[0].Loud {
		t.Fatalf("loud control: %+v", got)
	}
	got = Analyze([]models.Exchange{mk("https:app.example.test/dashboard",
		`<style>@import "https://app.example.test/x.css";</style>`)})
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginImport || got[0].Loud {
		t.Errorf("quiet control: %+v", got)
	}
	// Lookalikes: a non-special scheme gains no authority,
	// and a relative reference has no page host.
	for _, pageURL := range []string{
		"httpsx:app.example.test/dashboard",
		"javascript:app.example.test/dashboard",
		"/dashboard",
	} {
		if got := Analyze([]models.Exchange{mk(pageURL, httpImport)}); len(got) != 0 {
			t.Errorf("lookalike page %q: %+v, want none", pageURL, got)
		}
	}
}
