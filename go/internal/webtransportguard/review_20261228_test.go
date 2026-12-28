package webtransportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a \x escape inside a bracket-access
// string spells the constructor/method name the lexer
// decodes (window['WebTrans\x70ort']), so the keyword
// prefilter must not skip the snippet just because the
// plain keyword never appears.
func TestReview20261228HexEscapeSpellingsNotSkipped(t *testing.T) {
	cases := []struct{ name, body, verdict string }{
		{"ctor", `<script>new window['WebTrans\x70ort']('https://app.example.test/wt')</script>`,
			VerdictConnect},
		{"bidi", `<script>t['createBidirectional\x53tream']()</script>`,
			VerdictBidiStream},
	}
	for _, c := range cases {
		entries := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		found := false
		for _, e := range entries {
			if e.Verdict == c.verdict {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: verdict %s not in %+v", c.name, c.verdict, entries)
		}
	}
	// Positive controls: the plain spelling still flags,
	// and a hex-escaped lookalike / mere mention stays
	// quiet.
	entries := Analyze([]models.Exchange{
		ex("https://app.example.test/x",
			`<script>new WebTransport('https://app.example.test/wt')</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictConnect {
		t.Errorf("plain spelling lost: %+v", entries)
	}
	for _, body := range []string{
		`<script>new window['WebTrans\x70ort2']('https://app.example.test/wt')</script>`,
		`<script>const label = 'WebTrans\x70ort is a word';</script>`,
	} {
		if entries := Analyze([]models.Exchange{
			ex("https://app.example.test/x", body),
		}); len(entries) != 0 {
			t.Errorf("lookalike/mention flagged: %s -> %+v", body, entries)
		}
	}
}
