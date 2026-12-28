package webtransportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: the createBidirectionalStream
// method taken as a value and invoked with its receiver
// — const cs = t.createBidirectionalStream; cs.call(t)
// — is the same stream shape and must inventory. A bare
// cs() throws Illegal invocation and stays quiet, as do
// a rebound alias and a held-but-uncalled alias.
func TestReview20261228dBidiMethodAlias(t *testing.T) {
	live := []string{
		`<script>const cs=t.createBidirectionalStream; cs.call(t)</script>`,
		`<script>const {createBidirectionalStream:cs}=t; cs.apply(t,[])</script>`,
		`<script>let cs; cs=t.createBidirectionalStream; cs.bind(t)()</script>`,
		`<script>const cs=t.createBidirectionalStream; const c2=cs; c2.call(t)</script>`,
		// Positive control: direct spelling still fires.
		`<script>t.createBidirectionalStream()</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictBidiStream || got[0].Hits != 1 {
			t.Errorf("method alias %q: got %+v want one bidi_stream hit", body, got)
		}
	}
	quiet := []string{
		`<script>const cs=t.createBidirectionalStream; cs()</script>`,
		`<script>let cs=t.createBidirectionalStream; cs=fake; cs.call(t)</script>`,
		`<script>cs.call(t); const cs=t.createBidirectionalStream;</script>`,
		`<script>const cs=t.createBidirectionalStream;</script>`,
		`<script>const cs=t.createSomethingElse; cs.call(t)</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("bare/rebound alias flagged %q: %+v", body, got)
		}
	}
}
