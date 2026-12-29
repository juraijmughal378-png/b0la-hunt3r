package webtransportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: an identity escape or a line continuation
// inside a bracket-access string spells the constructor /
// method name the lexer decodes ('Web\Transport' and
// 'WebTrans\<LF>port' are both the string WebTransport),
// so the keyword prefilter must not skip the snippet just
// because the plain keyword never appears — the same
// hole the \x spelling closed on 2026-12-28.
func Test20261229IdentityEscapeSpellingsNotSkipped(t *testing.T) {
	live := []struct{ name, body, verdict string }{
		{"ctor identity escape",
			`<script>new window['Web\Transport']('https://app.example.test/wt')</script>`,
			VerdictConnect},
		{"ctor line continuation",
			"<script>new window['WebTrans\\\nport']('https://app.example.test/wt')</script>",
			VerdictConnect},
		{"bidi identity escape",
			`<script>t['create\BidirectionalStream']()</script>`,
			VerdictBidiStream},
		{"bidi line continuation",
			"<script>t['createBidirectional\\\nStream']()</script>",
			VerdictBidiStream},
	}
	for _, c := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("%s: got %+v want one %s hit", c.name, got, c.verdict)
		}
	}
	// Positive controls: the plain and \x spellings still
	// flag, and identity-escaped lookalikes / mere mentions
	// / commented shapes stay quiet.
	for _, body := range []string{
		`<script>new WebTransport('https://app.example.test/wt')</script>`,
		`<script>new window['WebTrans\x70ort']('https://app.example.test/wt')</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictConnect {
			t.Errorf("control spelling lost %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>new window['Web\Transport2']('https://app.example.test/wt')</script>`,
		`<script>const label = 'Web\Transport is a word';</script>`,
		`<script>// new window['Web\Transport']()</script>`,
		`<script>t['create\BidirectionalStream2']()</script>`,
	} {
		if got := Analyze([]models.Exchange{
			ex("https://app.example.test/x", body),
		}); len(got) != 0 {
			t.Errorf("lookalike/mention/comment flagged %q: %+v", body, got)
		}
	}
}
