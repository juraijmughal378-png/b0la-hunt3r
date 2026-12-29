package rebind

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: duplicate JSON keys in
// the binding body. A first-wins stack binds the victim
// team in the first copy; a last-wins parse kept only
// the second copy and the cross-identity binding
// vanished.
func TestLaneAFDuplicateJSONKeys20261229b(t *testing.T) {
	const victim = "209f5b8b-b06b-4434-8a64-2b7060612186"
	const other = "309f5b8b-b06b-4434-8a64-2b7060612186"
	disc := models.Exchange{
		IdentityLabel: "bob", Method: "GET",
		URL: "https://app.example.test/api/things", Status: 200,
		ResponseBody: `{"team":"` + victim + `"}`,
	}
	use := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/api/things", Status: 200,
		RequestBody: `{"team":"` + victim + `","team":"` + other + `"}`,
	}
	// Both copies are inventoried: the victim copy as
	// cross-identity, the undisclosed copy as unknown
	// provenance.
	es := Analyze([]models.Exchange{disc, use})
	foundCross := false
	for _, e := range es {
		foundCross = foundCross || e.Verdict == VerdictCrossServed
	}
	if len(es) != 2 || !foundCross {
		t.Errorf("duplicate team keys: got %v, want %s plus unknown-provenance entry", es, VerdictCrossServed)
	}
	// Positive controls: binding only the undisclosed
	// second value is unknown provenance, not cross, and
	// the caller's own disclosed value stays quiet even
	// duplicated.
	use.RequestBody = `{"team":"` + other + `"}`
	es = Analyze([]models.Exchange{disc, use})
	if len(es) != 1 || es[0].Verdict != VerdictUnknownServed {
		t.Errorf("undisclosed only: got %v, want %s", es, VerdictUnknownServed)
	}
	ownDisc := disc
	ownDisc.IdentityLabel = "alice"
	use.RequestBody = `{"team":"` + victim + `","team":"` + victim + `"}`
	if es := Analyze([]models.Exchange{ownDisc, use}); len(es) != 0 {
		t.Errorf("own duplicated: got %v, want none", es)
	}
}
