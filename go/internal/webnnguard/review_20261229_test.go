package webnnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a navigator alias is the same
// object — const nav = navigator; nav.ml.createContext()
// must inventory (webgpuguard already tracks this
// alias). A fake or shadowed source, a rebound alias,
// or a held-but-unused alias stays quiet.
func TestReview20261229NavigatorAlias(t *testing.T) {
	live := []string{
		`<script>const nav=navigator; nav.ml.createContext()</script>`,
		`<script>const nav=window.navigator; nav.ml.createContext()</script>`,
		`<script>const {navigator:nav}=window; nav.ml.createContext()</script>`,
		`<script>const nav=navigator; const ml=nav.ml; ml.createContext()</script>`,
		`<script>const nav=navigator; const n2=nav; n2.ml.createContext()</script>`,
		`<script>let nav; nav=navigator; nav.ml.createContext()</script>`,
		`<script>const navigator=fake; const nav=window.navigator; nav.ml.createContext()</script>`,
		// Positive control: direct spelling still fires.
		`<script>navigator.ml.createContext()</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreateContext || got[0].Hits != 1 {
			t.Errorf("navigator alias %q: got %+v want one create_context hit", body, got)
		}
	}
	quiet := []string{
		`<script>const nav=fake; nav.ml.createContext()</script>`,
		`<script>let nav=navigator; nav=fake; nav.ml.createContext()</script>`,
		`<script>nav.ml.createContext(); const nav=navigator;</script>`,
		`<script>const nav=navigator;</script>`,
		`<script>const navigator=fake; const nav=navigator; nav.ml.createContext()</script>`,
		`<script>const nav=navigator.foo; nav.ml.createContext()</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("fake/rebound navigator alias flagged %q: %+v", body, got)
		}
	}
}
