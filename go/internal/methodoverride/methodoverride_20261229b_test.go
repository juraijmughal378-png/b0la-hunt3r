package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: duplicate/array
// parameter spellings. Array-notation carriers
// (_method[]=DELETE, _method[0]=DELETE) are read as the
// override field by PHP/Rails-style parameter parsing,
// exactly like the scalar spelling.
func TestLaneAFArrayMethodParam20261229b(t *testing.T) {
	for _, q := range []string{"_method[]=DELETE", "_method[0]=DELETE", "_method%5B%5D=DELETE"} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/items/1?" + q, Status: 200,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictMutatingTunnel || !es[0].Loud {
			t.Errorf("query %s: got %v, want loud %s", q, es, VerdictMutatingTunnel)
		}
	}
	// Positive controls: an unknown verb in array notation
	// is not a tunnel, and the scalar spelling still counts.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/items/1?_method[]=TELEPORT", Status: 200,
	}})
	if len(es) != 0 {
		t.Errorf("unknown verb: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/items/1?_method=DELETE", Status: 200,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictMutatingTunnel {
		t.Errorf("scalar: got %v, want %s", es, VerdictMutatingTunnel)
	}
}
