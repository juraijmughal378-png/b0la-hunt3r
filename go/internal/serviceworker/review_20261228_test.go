package serviceworker

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a punycode host and its unicode
// spelling are the same origin in a browser (IDNA), so a
// worker script spelled the other way is same-origin,
// not a loud cross-origin registration; the two page
// spellings also aggregate as one origin.
func TestReview28PunycodeSameOrigin(t *testing.T) {
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url, ResponseBody: body}
	}
	cases := []struct{ page, body string }{
		{"https://münchen.example.test/page",
			`navigator.serviceWorker.register('https://xn--mnchen-3ya.example.test/sw.js')`},
		{"https://xn--mnchen-3ya.example.test/page",
			`navigator.serviceWorker.register('https://münchen.example.test/sw.js')`},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{mk(c.page, c.body)})
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript || got[0].Loud {
			t.Errorf("punycode/unicode same host judged cross-origin: page %q -> %+v", c.page, got)
		}
	}
	// Root scope spelled in punycode on the unicode page
	// is a same-origin broad scope, not a refused one.
	got := Analyze([]models.Exchange{mk(
		"https://münchen.example.test/app/page",
		`navigator.serviceWorker.register('/sw.js',{scope:'https://xn--mnchen-3ya.example.test/'})`)})
	foundBroad := false
	for _, e := range got {
		if e.Verdict == VerdictBroadScope {
			foundBroad = true
		}
		if e.Loud {
			t.Errorf("punycode scope made loud: %+v", got)
		}
	}
	if !foundBroad {
		t.Errorf("punycode root scope not broad: %+v", got)
	}
	// The two page spellings are one origin for grouping.
	got = Analyze([]models.Exchange{
		mk("https://münchen.example.test/page",
			`navigator.serviceWorker.register('/sw.js')`),
		mk("https://xn--mnchen-3ya.example.test/page",
			`navigator.serviceWorker.register('/sw.js')`),
	})
	if len(got) != 1 || got[0].Hits != 2 {
		t.Errorf("punycode/unicode pages split: %+v", got)
	}
	// Positive controls: a genuinely different host is
	// still loud cross-origin, http still loud, and an
	// ordinary same-origin registration still quiet.
	got = Analyze([]models.Exchange{mk("https://app.example.test/page",
		`navigator.serviceWorker.register('https://evil.example.test/sw.js')`)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginScript || !got[0].Loud {
		t.Errorf("cross-origin control: %+v", got)
	}
	got = Analyze([]models.Exchange{mk("https://app.example.test/page",
		`navigator.serviceWorker.register('http://app.example.test/sw.js')`)})
	foundHTTP := false
	for _, e := range got {
		if e.Verdict == VerdictHTTPScript && e.Loud {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("http control: %+v", got)
	}
	got = Analyze([]models.Exchange{mk("https://app.example.test/page",
		`navigator.serviceWorker.register('/sw.js')`)})
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript || got[0].Loud {
		t.Errorf("same-origin control: %+v", got)
	}
}
