package corspreflight

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host folding in the
// origin value. An origin spelled with ideographic or
// halfwidth dots (https://evil\u3002example) names the
// same host a browser serialises with plain dots, so
// its plain-dot reflection is the same reflection.
func TestLaneAXIdeographicOriginValue20261229c(t *testing.T) {
	for _, origin := range []string{"https://evil\u3002example", "https://evil\uff61example"} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://app.example.test/api?origin=" + origin,
			Status: 200, ResponseBody: `{"next":"https://evil.example/home"}`,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictOriginParamReflected {
			t.Errorf("origin %s: got %v, want one %s entry", origin, es, VerdictOriginParamReflected)
		}
	}
	// Positive controls: a different host reflected is
	// not this origin, and the plain spelling counts.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/api?origin=https://evil\u3002example",
		Status: 200, ResponseBody: `{"next":"https://other.example/home"}`,
	}})
	if len(es) != 0 {
		t.Errorf("different host: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/api?origin=https://evil.example",
		Status: 200, ResponseBody: `{"next":"https://evil.example/home"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("plain: got %v, want %s", es, VerdictOriginParamReflected)
	}
}
