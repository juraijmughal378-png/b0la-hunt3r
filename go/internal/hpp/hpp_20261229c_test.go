package hpp

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: duplicate values in a
// JSON array. {"role":["viewer","admin"]} carries two
// copies of the security parameter exactly like the
// duplicated-key and array-notation spellings; the JSON
// scanner skipped array values whole.
func TestLaneAXJSONArrayValues20261229c(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/x", Status: 200,
		RequestBody: `{"role":["viewer","admin"]}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictSecurityDuplicated {
		t.Errorf("array values: got %v, want one %s entry", es, VerdictSecurityDuplicated)
	}
	// Positive controls: identical array copies are not
	// a collision, a non-security array stays quiet, and
	// the plain duplicated spelling still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/x", Status: 200,
		RequestBody: `{"role":["viewer","viewer"]}`,
	}})
	for _, e := range es {
		if e.Verdict == VerdictSecurityDuplicated {
			t.Errorf("identical copies: got %v, want no %s", es, VerdictSecurityDuplicated)
		}
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/x", Status: 200,
		RequestBody: `{"theme":["dark","light"]}`,
	}})
	for _, e := range es {
		if e.Verdict == VerdictSecurityDuplicated || e.Loud {
			t.Errorf("non-security array: got %v, want no loud %s", es, VerdictSecurityDuplicated)
		}
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/x?role=viewer&role=admin", Status: 200,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictSecurityDuplicated {
		t.Errorf("plain: got %v, want %s", es, VerdictSecurityDuplicated)
	}
}
