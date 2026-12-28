package webnnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: the createContext method taken as
// a value and invoked with its receiver — const cc =
// navigator.ml.createContext; cc.call(navigator.ml) —
// is the same ceremony and must inventory. A bare cc()
// throws Illegal invocation and stays quiet, as do a
// fake source and a rebound alias.
func TestReview20261228dCreateContextMethodAlias(t *testing.T) {
	live := []string{
		`<script>const cc=navigator.ml.createContext; cc.call(navigator.ml)</script>`,
		`<script>const {createContext:cc}=navigator.ml; cc.apply(navigator.ml,[])</script>`,
		`<script>const ml=navigator.ml; const cc=ml.createContext; cc.call(ml)</script>`,
		`<script>let cc; cc=navigator.ml.createContext; cc.bind(navigator.ml)()</script>`,
		`<script>const cc=navigator.ml.createContext; const c2=cc; c2.call(navigator.ml)</script>`,
		// Positive control: direct spelling still fires.
		`<script>navigator.ml.createContext()</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreateContext || got[0].Hits != 1 {
			t.Errorf("method alias %q: got %+v want one create_context hit", body, got)
		}
	}
	quiet := []string{
		`<script>const cc=navigator.ml.createContext; cc()</script>`,
		`<script>const cc=fake.createContext; cc.call(fake)</script>`,
		`<script>let cc=navigator.ml.createContext; cc=fake; cc.call(navigator.ml)</script>`,
		`<script>cc.call(navigator.ml); const cc=navigator.ml.createContext;</script>`,
		`<script>const cc=navigator.ml.createContext;</script>`,
		`<script>const navigator=fake; const cc=navigator.ml.createContext; cc.call(navigator.ml)</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("bare/fake/rebound alias flagged %q: %+v", body, got)
		}
	}
}
