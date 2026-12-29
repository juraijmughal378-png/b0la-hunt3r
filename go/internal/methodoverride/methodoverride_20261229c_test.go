package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: duplicate headers.
// Stacks disagree on first-vs-last duplicate override
// headers, so a mutating verb in the second copy is a
// real tunnel even when a safe verb rides first; only
// the first copy's value was judged.
func TestLaneAXDuplicateOverrideHeader20261229c(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/items/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-http-method-override", Present: true, Value: "GET"},
			{Name: "x-http-method-override", Present: true, Value: "DELETE"},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictMutatingTunnel || !es[0].Loud {
		t.Errorf("duplicate override header: got %v, want loud %s", es, VerdictMutatingTunnel)
	}
	// Positive controls: duplicate safe verbs are no
	// tunnel, and the mutating-first order still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/items/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-http-method-override", Present: true, Value: "GET"},
			{Name: "x-http-method-override", Present: true, Value: "HEAD"},
		},
	}})
	for _, e := range es {
		if e.Verdict == VerdictMutatingTunnel {
			t.Errorf("duplicate safe: got %v, want no %s", es, VerdictMutatingTunnel)
		}
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/items/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-http-method-override", Present: true, Value: "DELETE"},
			{Name: "x-http-method-override", Present: true, Value: "GET"},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictMutatingTunnel {
		t.Errorf("mutating first: got %v, want %s", es, VerdictMutatingTunnel)
	}
}
