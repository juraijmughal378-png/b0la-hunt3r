package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: worker/worklet/xslt preload destinations
// fetch executable code; an http preload of one is the
// same plaintext code load as as=script/worker.
func TestReview20261229ExecutablePreloadDestinations(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, as := range []string{
		"serviceworker", "sharedworker", "audioworklet",
		"paintworklet", "xslt",
	} {
		body := `<link rel="preload" as="` + as + `" href="http://cdn.example.test/x">`
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPCodePreload]; !ok || !e.Loud {
			t.Errorf("http preload as=%s not loud code preload: %+v", as, entries)
		}
	}
	// Controls: https worker preload is inventory only,
	// http image preload is not code, ordinary http
	// script preload still loud.
	entries := Analyze([]models.Exchange{page(home,
		`<link rel="preload" as="serviceworker" href="https://cdn.example.test/sw.js" crossorigin>`)})
	if _, ok := verdicts(entries)[VerdictHTTPCodePreload]; ok {
		t.Errorf("https serviceworker preload judged http: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home,
		`<link rel="preload" as="image" href="http://cdn.example.test/x.png">`)})
	if _, ok := verdicts(entries)[VerdictHTTPCodePreload]; ok {
		t.Errorf("http image preload judged code: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home,
		`<link rel="preload" as="script" href="http://cdn.example.test/x.js">`)})
	if e, ok := verdicts(entries)[VerdictHTTPCodePreload]; !ok || !e.Loud {
		t.Errorf("ordinary http script preload: %+v", entries)
	}
}
