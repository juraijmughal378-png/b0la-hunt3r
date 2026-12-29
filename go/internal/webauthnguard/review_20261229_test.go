package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: a parenthesised method call
// keeps its receiver — (navigator.credentials.create)()
// is the same ceremony as the plain spelling, through
// direct, alias, navigator-alias and PublicKeyCredential
// receivers. credentialguard already inventories the
// parenthesised get; webauthnguard was the weaker door.
// A bare parenthesised reference (no call) stays quiet.
func TestReview20261229ParenthesisedCreate(t *testing.T) {
	live := map[string]string{
		"direct":   `<script>(navigator.credentials.create)({publicKey:{}})</script>`,
		"comma":    `<script>(0,navigator.credentials.create)({publicKey:{}})</script>`,
		"alias":    `<script>const c=navigator.credentials; (c.create)({publicKey:{}})</script>`,
		"navalias": `<script>const n=navigator; (n.credentials.create)({publicKey:{}})</script>`,
		"pkc":      `<script>(PublicKeyCredential.getClientCapabilities)()</script>`,
		// Positive control: plain spelling still fires.
		"plain": `<script>navigator.credentials.create({publicKey:{}})</script>`,
	}
	for name, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Hits != 1 {
			t.Errorf("%s: got %+v want one hit", name, got)
		}
	}
	quiet := map[string]string{
		"bare reference": `<script>const cr=(navigator.credentials.create);</script>`,
		"fake receiver":  `<script>(fake.credentials.create)({publicKey:{}})</script>`,
		"lookalike":      `<script>(navigator.credentials.createMore)({publicKey:{}})</script>`,
	}
	for name, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s flagged: %+v", name, got)
		}
	}
}
