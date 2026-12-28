package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a parenthesised receiver/source is the
// same object — (navigator).credentials.create(),
// (navigator.credentials).create(), const c =
// (navigator.credentials) and (PublicKeyCredential).method()
// must inventory like the unparenthesised spellings. A call
// result wrapping the name, foo(navigator).credentials…,
// is a different receiver and stays quiet.
func TestReview20261228ParenthesisedReceiver(t *testing.T) {
	live := []struct{ body, verdict string }{
		{`<script>(navigator).credentials.create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>(navigator.credentials).create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>((window.navigator).credentials).create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>const c=(navigator.credentials); c.create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>const c=(navigator).credentials; c.create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>const nav=(navigator); nav.credentials.create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>const c=navigator.credentials; (c).create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>const nav=navigator; (nav).credentials.create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>(PublicKeyCredential).getClientCapabilities()</script>`, VerdictGetClientCapabilities},
		{`<script>(window.PublicKeyCredential).isConditionalMediationAvailable()</script>`, VerdictPublicKeyCredential},
		{`<script>const P=(PublicKeyCredential); P.getClientCapabilities()</script>`, VerdictGetClientCapabilities},
		{`<script>const P=PublicKeyCredential; (P).getClientCapabilities()</script>`, VerdictGetClientCapabilities},
		// Positive controls: plain spellings still fire.
		{`<script>navigator.credentials.create({publicKey:{}})</script>`, VerdictCreate},
		{`<script>PublicKeyCredential.getClientCapabilities()</script>`, VerdictGetClientCapabilities},
	}
	for _, c := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("parenthesised %q: got %+v want one %s hit", c.body, got, c.verdict)
		}
	}
	quiet := []string{
		`<script>foo(navigator).credentials.create({publicKey:{}})</script>`,
		`<script>foo(navigator.credentials).create({publicKey:{}})</script>`,
		`<script>const c=foo(navigator).credentials; c.create({publicKey:{}})</script>`,
		`<script>const c=navigator.credentials; foo(c).create({publicKey:{}})</script>`,
		`<script>foo(PublicKeyCredential).getClientCapabilities()</script>`,
		`<script>const P=foo(PublicKeyCredential); P.getClientCapabilities()</script>`,
		// Safe-shape control: no ceremony at all.
		`<script>const c=(navigator.credentials);</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("call-result receiver flagged %q: %+v", body, got)
		}
	}
}
