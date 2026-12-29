package rebind

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host folding in origin
// scoping. The ideographic/fullwidth/halfwidth dots are
// label separators under UTS46, so a binding sent to
// app\u3002example\u3002test is sent to the origin that
// disclosed the victim value; scoping it apart demoted
// the cross-identity binding to unknown provenance.
func TestLaneAXIdeographicOrigin20261229c(t *testing.T) {
	const victim = "209f5b8b-b06b-4434-8a64-2b7060612186"
	disc := models.Exchange{
		IdentityLabel: "bob", Method: "GET",
		URL: "https://app.example.test/api/things", Status: 200,
		ResponseBody: `{"team":"` + victim + `"}`,
	}
	for _, host := range []string{"app\u3002example\u3002test", "app\uff0eexample\uff0etest", "app\uff61example\uff61test"} {
		use := models.Exchange{
			IdentityLabel: "alice", Method: "POST",
			URL: "https://" + host + "/api/things", Status: 200,
			RequestBody: `{"team":"` + victim + `"}`,
		}
		es := Analyze([]models.Exchange{disc, use})
		if len(es) != 1 || es[0].Verdict != VerdictCrossServed {
			t.Errorf("host %s: got %v, want one %s entry", host, es, VerdictCrossServed)
		}
	}
	// Positive controls: a genuinely different host's
	// binding stays unknown provenance, and the plain
	// same-host binding still counts as cross.
	use := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://other\u3002example\u3002test/api/things", Status: 200,
		RequestBody: `{"team":"` + victim + `"}`,
	}
	es := Analyze([]models.Exchange{disc, use})
	if len(es) != 1 || es[0].Verdict != VerdictUnknownServed {
		t.Errorf("different host: got %v, want %s", es, VerdictUnknownServed)
	}
	use.URL = "https://app.example.test/api/things"
	es = Analyze([]models.Exchange{disc, use})
	if len(es) != 1 || es[0].Verdict != VerdictCrossServed {
		t.Errorf("plain: got %v, want %s", es, VerdictCrossServed)
	}
}
