package hostinject

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: duplicate JSON keys.
// A first-wins stack reads the supplied host in the
// first copy; a last-wins parse kept only the empty
// second copy and inventoried nothing.
func TestLaneAFDuplicateJSONKeys20261229b(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/reset", Status: 200,
		RequestBody: `{"host":"evil.example","host":""}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictHostParamServed {
		t.Errorf("duplicate host keys: got %v, want one %s entry", es, VerdictHostParamServed)
	}
	// Positive controls: duplicate empty copies carry no
	// host value, and the supplied-last order (already
	// caught by last-wins parsing) still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/reset", Status: 200,
		RequestBody: `{"host":"","host":""}`,
	}})
	if len(es) != 0 {
		t.Errorf("duplicate empty: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/reset", Status: 200,
		RequestBody: `{"host":"","host":"evil.example"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictHostParamServed {
		t.Errorf("supplied last: got %v, want %s", es, VerdictHostParamServed)
	}
}
