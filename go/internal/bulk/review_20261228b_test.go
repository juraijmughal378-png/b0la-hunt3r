package bulk

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): an exchange with no identity label
// was pooled as a distinct identity named "", so an
// unlabeled success beside bob's whole-request 403 (or an
// unlabeled 403 beside alice's success) fabricated
// per-item visibility — the unlabeled exchange may be the
// very caller who was refused/succeeded, so it proves no
// differing authorisation decision.
func TestReview20261228bUnlabeledIdentityNotPerItemVisible(t *testing.T) {
	for _, tc := range []struct{ succeeded, refused string }{
		{"", "bob"},
		{"alice", ""},
		{"  ", "bob"},
		{"alice", "\u200b"},
	} {
		ops := Analyze(reviewSpec(t), []models.Exchange{
			ex(tc.succeeded, "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
			ex(tc.refused, "POST", "http://lab/api/docs/batch", 403, `{"document_ids":[2]}`),
		})
		if len(ops) != 1 || ops[0].Visibility != VisibilityUnverifiable {
			t.Errorf("succeeded=%q refused=%q ops=%+v, want unverifiable",
				tc.succeeded, tc.refused, ops)
		}
	}
	// Positive control: two genuinely different named
	// callers still show a differing decision.
	ops := Analyze(reviewSpec(t), []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
		ex("bob", "POST", "http://lab/api/docs/batch", 403, `{"document_ids":[2]}`),
	})
	if len(ops) != 1 || ops[0].Visibility != VisibilityVisible {
		t.Fatalf("alice/bob control ops=%+v, want visible", ops)
	}
	// Lookalike control: the same named caller refused
	// stays unverifiable.
	ops = Analyze(reviewSpec(t), []models.Exchange{
		ex("alice", "POST", "http://lab/api/docs/batch", 200, `{"document_ids":[1]}`),
		ex("alice", "POST", "http://lab/api/docs/batch", 403, `{"document_ids":[2]}`),
	})
	if len(ops) != 1 || ops[0].Visibility != VisibilityUnverifiable {
		t.Fatalf("alice/alice control ops=%+v, want unverifiable", ops)
	}
}
