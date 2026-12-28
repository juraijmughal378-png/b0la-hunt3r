package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: the create method taken as a value
// and invoked with its receiver — const cr =
// navigator.credentials.create; cr.call(navigator.
// credentials, …) — is the same ceremony and must
// inventory. A bare cr() throws Illegal invocation and
// stays quiet, as do a fake source and a rebound alias.
func TestReview20261228dCreateMethodAlias(t *testing.T) {
	live := []string{
		`<script>const cr=navigator.credentials.create; cr.call(navigator.credentials,{publicKey:{}})</script>`,
		`<script>const {create:cr}=navigator.credentials; cr.apply(navigator.credentials,[{publicKey:{}}])</script>`,
		`<script>let cr; cr=navigator.credentials.create; cr.bind(navigator.credentials)({publicKey:{}})</script>`,
		`<script>const cr=navigator.credentials.create; const c2=cr; c2.call(navigator.credentials,{publicKey:{}})</script>`,
		`<script>const c=navigator.credentials; const cr=c.create; cr.call(c,{publicKey:{}})</script>`,
		// Positive control: direct spelling still fires.
		`<script>navigator.credentials.create({publicKey:{}})</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreate || got[0].Hits != 1 {
			t.Errorf("method alias %q: got %+v want one create hit", body, got)
		}
	}
	quiet := []string{
		`<script>const cr=navigator.credentials.create; cr({publicKey:{}})</script>`,
		`<script>const cr=fake.create; cr.call(fake,{publicKey:{}})</script>`,
		`<script>let cr=navigator.credentials.create; cr=fake; cr.call(navigator.credentials,{publicKey:{}})</script>`,
		`<script>cr.call(navigator.credentials,{publicKey:{}}); const cr=navigator.credentials.create;</script>`,
		`<script>const cr=navigator.credentials.create;</script>`,
		`<script>const navigator=fake; const cr=navigator.credentials.create; cr.call(navigator.credentials,{publicKey:{}})</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("bare/fake/rebound alias flagged %q: %+v", body, got)
		}
	}
}
