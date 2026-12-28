package accessmatrix

// Lane L (2026-12-25) verdict honesty: an object whose owner
// contradicts the matrix must not fabricate a verdict, and a
// refusal that never tested object access (OPTIONS/TRACE/
// CONNECT, or a different host) is inconclusive, never
// as_expected enforcement. Leaked canary content still
// counts; a bare ID from another origin does not
// (wave AG, 2026-12-28).

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

func TestLaneL20261225OwnerMismatchIsInconclusive(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42") // alice's

	// Same ID/endpoint, but the object handed in is bob's:
	// neither bob (its owner) nor alice (the matrix owner)
	// may be judged against the stale cell.
	alien := thing42
	alien.OwnerLabel = "bob"
	for _, identity := range []string{"bob", "alice"} {
		got := ClassifyAccess(matrix, alien, identity, 200, true)
		if got.Verdict != "inconclusive" || got.Expected != "unknown" {
			t.Errorf("%s vs alien object = %+v, want inconclusive/unknown", identity, got)
		}
	}
	// The consistent object still classifies both ways.
	if got := ClassifyAccess(matrix, thing42, "bob", 200, true); got.Verdict != "policy_violation" {
		t.Errorf("bob vs alice's thing = %+v, want policy_violation", got)
	}
	if got := ClassifyAccess(matrix, thing42, "alice", 200, true); got.Verdict != "as_expected" {
		t.Errorf("alice vs own thing = %+v, want as_expected", got)
	}

	// Override cells legitimately differ from ownership: an
	// admin allowed everywhere and a suspended owner denied
	// keep their verdicts.
	overridden, err := BuildAccessMatrix(own, []string{"alice", "bob", "admin"},
		[]models.PolicyOverride{
			{IdentityLabel: "admin", ObjectID: Wildcard, Expected: Allowed},
			{IdentityLabel: "alice", ObjectID: "42", Expected: Denied},
		})
	if err != nil {
		t.Fatal(err)
	}
	if got := ClassifyAccess(overridden, thing42, "admin", 200, true); got.Verdict != "as_expected" {
		t.Errorf("admin override = %+v, want as_expected", got)
	}
	if got := ClassifyAccess(overridden, thing42, "alice", 403, false); got.Verdict != "as_expected" {
		t.Errorf("suspended owner override = %+v, want as_expected", got)
	}
}

func TestLaneL20261225UntestedRefusalIsNotEnforcement(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"OPTIONS", "TRACE", "CONNECT", "options"} {
		verdicts := VerdictsForExchange(matrix, own,
			exchange("bob", method, base+"/api/things/42", 403, `{"error":"no"}`, ""))
		if len(verdicts) != 1 || verdicts[0].Verdict != "inconclusive" {
			t.Errorf("%s 403 verdicts=%+v, want one inconclusive", method, verdicts)
		}
	}
	// A real access method refused is still enforcement, and
	// content leaked on an OPTIONS response still counts.
	verdicts := VerdictsForExchange(matrix, own,
		exchange("bob", "GET", base+"/api/things/42", 403, `{"error":"no"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("GET 403 verdicts=%+v, want as_expected", verdicts)
	}
	verdicts = VerdictsForExchange(matrix, own,
		exchange("bob", "OPTIONS", base+"/api/things/42", 200, `{"id":42,"secret":"a-secret"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Fatalf("OPTIONS 200 with content verdicts=%+v, want policy_violation", verdicts)
	}

	// A refusal from another host does not test this object.
	verdicts = VerdictsForExchange(matrix, own,
		exchange("bob", "GET", "https://other.example/api/things/42", 403, `{"error":"no"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "inconclusive" {
		t.Fatalf("other-host 403 verdicts=%+v, want one inconclusive", verdicts)
	}
	// A bare ID from another origin is a different
	// object, not this object's content (wave AG,
	// 2026-12-28; supersedes the lane L reading).
	verdicts = VerdictsForExchange(matrix, own,
		exchange("bob", "GET", "https://other.example/api/things/42", 200, `{"id":42,"secret":"a-secret"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "inconclusive" {
		t.Fatalf("other-host 200 with bare ID verdicts=%+v, want inconclusive", verdicts)
	}
}

// Default-port spellings of the source host are the same host;
// a canary leak surfaces from any host.
func TestLaneL20261225HostNormalisationAndCanary(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Register(models.OwnedObject{
		ObjectID: "7", OwnerLabel: "alice",
		SourceEndpoint: "GET http://lab.test/api/things/7",
	})
	own.Register(models.OwnedObject{
		ObjectID: "99", OwnerLabel: "alice",
		SourceEndpoint: "GET http://lab.test/api/things/99",
		CanaryMarker:   "b0la-canary-0123456789abcdef0123456789abcdef",
	})
	matrix, err := BuildAccessMatrix(own, []string{"alice", "bob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := VerdictsForExchange(matrix, own,
		exchange("bob", "GET", "http://lab.test:80/api/things/7", 403, `{"error":"no"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("default-port 403 verdicts=%+v, want as_expected", verdicts)
	}
	verdicts = VerdictsForExchange(matrix, own,
		exchange("bob", "GET", "https://other.example/anything", 200,
			`{"note":"b0la-canary-0123456789abcdef0123456789abcdef"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Fatalf("other-host canary verdicts=%+v, want policy_violation", verdicts)
	}
}
