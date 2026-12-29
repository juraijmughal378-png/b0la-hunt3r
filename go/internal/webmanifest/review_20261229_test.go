package webmanifest

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: aggregation already folds IDNA
// spellings of one host (fullwidth, ideographic dot —
// review 2026-12-28), but same-host judgement did not:
// a fullwidth start_url on the manifest's own host was
// loud cross-origin. A homoglyph host stays cross-origin.
func TestReview20261229FullwidthHostSameOrigin(t *testing.T) {
	quiet := []struct {
		name string
		ex   models.Exchange
	}{
		{"fullwidth start_url", manifestJSON(
			"https://app.example.test/m.json",
			`{"start_url":"https://ａｐｐ.example.test/"}`)},
		{"fullwidth scope", manifestJSON(
			"https://app.example.test/m.json",
			`{"scope":"https://ａｐｐ.example.test/"}`)},
		{"ideographic dot start_url", manifestJSON(
			"https://app.example.test/m.json",
			`{"start_url":"https://app。example。test/"}`)},
		{"fullwidth loopback downgrade", manifestJSON(
			"https://127.0.0.1/m.json",
			`{"start_url":"http://１２７．０．０．１/"}`)},
	}
	for _, c := range quiet {
		got := Analyze([]models.Exchange{c.ex})
		if len(got) != 1 || got[0].Loud ||
			got[0].Verdict != VerdictSameOrigin {
			t.Errorf("%s: got %+v want one quiet same-origin entry", c.name, got)
		}
	}
	link := Analyze([]models.Exchange{page(
		"https://app.example.test/page",
		`<link rel="manifest" href="https://ａｐｐ.example.test/m.json">`)})
	if len(link) != 1 || link[0].Loud ||
		len(link[0].Shapes) != 1 || link[0].Shapes[0] != "link:same-origin" {
		t.Errorf("fullwidth manifest link: %+v want quiet link:same-origin", link)
	}
	// Positive controls: a genuinely cross-origin and a
	// homoglyph start_url stay loud, as does an http
	// start_url on the same host.
	cross := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"https://evil.example.test/"}`)})
	if e, ok := verdicts(cross)[VerdictCrossOriginStartURL]; !ok || !e.Loud {
		t.Errorf("cross-origin control lost: %+v", cross)
	}
	homoglyph := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"https://аpp.example.test/"}`)}) // Cyrillic а
	if e, ok := verdicts(homoglyph)[VerdictCrossOriginStartURL]; !ok || !e.Loud {
		t.Errorf("homoglyph start_url folded to same origin: %+v", homoglyph)
	}
	down := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"http://ａｐｐ.example.test/"}`)})
	if e, ok := verdicts(down)[VerdictHTTPStartURL]; !ok || !e.Loud {
		t.Errorf("fullwidth http start_url downgrade lost: %+v", down)
	}
	if _, ok := verdicts(down)[VerdictCrossOriginStartURL]; ok {
		t.Errorf("fullwidth http start_url also cross-origin: %+v", down)
	}
}
