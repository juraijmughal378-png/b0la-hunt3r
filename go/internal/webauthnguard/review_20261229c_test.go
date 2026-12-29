package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: a ceremony
// reached through Reflect.get — Reflect.get(navigator,
// "credentials").create(...) or Reflect.get(window,
// "navigator").credentials.create(...) — inventoried
// as nothing, while credentialguard already resolves
// the Reflect.get credentials spelling. The member
// name may be a literal concatenation; a fake receiver
// or a different member stays quiet.
func TestReview20261229cReflectGetCreate(t *testing.T) {
	live := map[string]string{
		"reflect credentials": `<script>Reflect.get(navigator,"credentials").create({publicKey:{}})</script>`,
		"reflect concat":      `<script>Reflect.get(navigator,"cred"+"entials").create({publicKey:{}})</script>`,
		"reflect window nav":  `<script>Reflect.get(window,"navigator").credentials.create({publicKey:{}})</script>`,
		"reflect global nav":  `<script>Reflect.get(globalThis,"navi"+"gator").credentials.create({publicKey:{}})</script>`,
		// Positive control: plain spelling still fires.
		"plain": `<script>navigator.credentials.create({publicKey:{}})</script>`,
	}
	for name, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreate || got[0].Hits != 1 {
			t.Errorf("%s: got %+v want one create hit", name, got)
		}
	}
	quiet := map[string]string{
		"fake receiver":  `<script>Reflect.get(fake,"credentials").create({publicKey:{}})</script>`,
		"other member":   `<script>Reflect.get(navigator,"language").create({publicKey:{}})</script>`,
		"case member":    `<script>Reflect.get(window,"Navigator").credentials.create({publicKey:{}})</script>`,
		"bare reference": `<script>Reflect.get(navigator,"credentials")</script>`,
	}
	for name, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s flagged: %+v", name, got)
		}
	}
}
