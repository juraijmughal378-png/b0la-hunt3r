package hpp

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: authorisation/money compound names
// (userRole, accessLevel, accountType, userType, tier,
// credits, quantity) duplicated with different values
// stayed quiet inventory while their role/plan/credit
// kin were loud.
func TestLaneKSecurityCompoundNames20261229(t *testing.T) {
	for _, p := range []string{
		"userRole", "accessLevel", "accountType", "userType",
		"tier", "credits", "quantity",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://app.example.test/x?" + p + "=viewer&" + p + "=admin",
			Status: 200,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictSecurityDuplicated || !es[0].Loud {
			t.Errorf("param %s: got %v, want loud %s", p, es, VerdictSecurityDuplicated)
		}
	}
	// Positive controls: same-value copies are not flagged
	// and a plain parameter stays quiet inventory.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/x?userRole=viewer&userRole=viewer", Status: 200,
	}})
	if len(es) != 0 {
		t.Errorf("same-value userRole: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/x?colour=red&colour=blue", Status: 200,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictDuplicated || es[0].Loud {
		t.Errorf("plain duplicate: got %v, want quiet %s", es, VerdictDuplicated)
	}
}
