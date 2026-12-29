package corspreflight

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: an origin parameter value reflected
// in scheme-relative form (https://evil.example sent,
// //evil.example echoed) is the same reflection with the
// scheme dropped; only the full spelling and its
// authority folds were matched.
func TestLaneKSchemeRelativeReflection20261229(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/api?origin=https://evil.example",
		Status: 200, ResponseBody: `{"next":"//evil.example/home"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("scheme-relative reflection: got %v, want one %s entry", es, VerdictOriginParamReflected)
	}
	// Positive controls: a different scheme-relative host
	// and a longer host that merely ends with the origin
	// host are not reflections.
	for _, body := range []string{
		`{"next":"//other.example/home"}`,
		`{"next":"//evil.example.evil.com/home"}`,
		`{"next":"//notevil.example/home"}`,
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://app.example.test/api?origin=https://evil.example",
			Status: 200, ResponseBody: body,
		}})
		if len(es) != 0 {
			t.Errorf("body %s: got %v, want none", body, es)
		}
	}
	// The verbatim reflection still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/api?origin=https://evil.example",
		Status: 200, ResponseBody: `{"next":"https://evil.example/home"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("verbatim reflection: got %v, want %s", es, VerdictOriginParamReflected)
	}
}
