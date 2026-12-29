package stateverify

import (
	"context"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane A): label distinctness used
// plain EqualFold plus a format-character refusal, so a
// fullwidth/lookalike spelling of the owner label
// ("ａlice", Cyrillic а) passed pre-traffic validation
// and the write/delete legs ran as a self-replay before
// the oracle refused to judge. Distinctness must use the
// same fold as proofcontract.FoldIdentityLabel, before
// any traffic.
func TestReview20261229SelfSpellingLabelsRefusedPreTraffic(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	for _, as := range []string{"\uff41lice", "\u0430lice", "ALICE", "alice\u0301"} {
		owner, other := alice, bob
		other.Label = as
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: owner, As: other, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if err == nil {
			t.Errorf("accessed-as %q (owner spelling) accepted", as)
		}
	}
	// Positive control: distinct labels still validate
	// (run proceeds; verdict shape is setup's business).
	srv2, marker2, alice2, bob2 := setup(t, true)
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice2, As: bob2, Marker: marker2,
		Read:  models.Exchange{Method: "GET", URL: srv2.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv2.URL + "/notes/note-1"},
	})
	if err != nil {
		t.Errorf("distinct labels refused: %v", err)
	}
}
