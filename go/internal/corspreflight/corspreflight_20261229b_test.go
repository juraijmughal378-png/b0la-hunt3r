package corspreflight

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: encoding layers. An
// origin parameter value that arrives percent-encoded
// (once in a JSON body, twice in the query) and is
// reflected decoded is the same reflection as the plain
// spelling; only the verbatim encoded form was matched.
func TestLaneAFEncodedOriginValue20261229b(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/api?origin=https%253A%252F%252Fevil.example",
		Status: 200, ResponseBody: `{"next":"https://evil.example/home"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("double-encoded query origin: got %v, want one %s entry", es, VerdictOriginParamReflected)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL:          "https://app.example.test/api",
		Status:       200,
		RequestBody:  `{"origin":"https%3A%2F%2Fevil.example"}`,
		ResponseBody: `{"next":"https://evil.example/home"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("encoded body origin: got %v, want one %s entry", es, VerdictOriginParamReflected)
	}
	// Positive controls: a different host reflected is not
	// this origin, and the plain spelling still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/api?origin=https%253A%252F%252Fevil.example",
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
