package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass (encoding /
// duplicate fields / case folding): a credentials
// binding that is not the first destructure entry, is
// quoted/computed, or is the second duplicate entry
// carried the ceremony past the inventory, as did a
// computed member name spelled through atob /
// String.fromCharCode / decodeURIComponent — all
// spellings credentialguard already resolves. JS names
// stay case-sensitive: NAVIGATOR is not navigator.
func TestReview20261229bDestructureAndEncodedMembers(t *testing.T) {
	live := map[string]string{
		"destructure second":   `<script>const {language:l,credentials:c}=navigator; c.create({publicKey:{}})</script>`,
		"destructure quoted":   `<script>const {'credentials':c}=navigator; c.create({publicKey:{}})</script>`,
		"destructure computed": `<script>const {['cred'+'entials']:c}=navigator; c.create({publicKey:{}})</script>`,
		"destructure dup":      `<script>const {credentials:c,credentials:d}=navigator; d.create({publicKey:{}})</script>`,
		"nav destructure 2nd":  `<script>const {location:l,navigator:n}=window; n.credentials.create({publicKey:{}})</script>`,
		"pkc destructure 2nd":  `<script>const {location:l,PublicKeyCredential:P}=window; P.getClientCapabilities()</script>`,
		"atob member":          `<script>navigator[atob("Y3JlZGVudGlhbHM=")].create({publicKey:{}})</script>`,
		"fromCharCode member":  `<script>navigator[String.fromCharCode(99,114,101,100,101,110,116,105,97,108,115)].create({publicKey:{}})</script>`,
		"decodeURI member":     `<script>navigator[decodeURIComponent("%63redentials")].create({publicKey:{}})</script>`,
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
		"fake destructure": `<script>const {language:l,credentials:c}=fake; c.create({publicKey:{}})</script>`,
		"case global":      `<script>NAVIGATOR.credentials.create({publicKey:{}})</script>`,
		"case method":      `<script>navigator.credentials.CREATE({publicKey:{}})</script>`,
		"lookalike member": `<script>navigator[atob("Y3JlZGVudGlhbHN4")].create({publicKey:{}})</script>`,
	}
	for name, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s flagged: %+v", name, got)
		}
	}
}
