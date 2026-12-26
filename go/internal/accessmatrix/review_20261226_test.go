package accessmatrix

// Review 2026-12-26: matrix verdict demotion gaps. The
// reserved anonymous identity is never an owner, so its
// expectation derives from ownership even when the roster
// never listed it; the candidate whose family directly
// explains a ref beats a bridge-explained namesake; and a
// padded OPTIONS/TRACE/CONNECT spelling is still a method
// that does not test object access.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// A roster-default matrix (owners + conflict parties)
// contains no anonymous cell, so an unauthenticated leak
// of a private object classified inconclusive instead of
// policy_violation. Anonymous is a class, not a roster
// member: denied for private objects, allowed for shared
// ones, and an explicit override cell still wins. An
// unknown named identity and an empty label stay unknown.
func TestReview20261226AnonymousExpectationDerivesFromOwnership(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	for _, label := range []string{"anonymous", "Anonymous", " anonymous "} {
		if got := ClassifyAccess(matrix, thing42, label, 200, true); got.Verdict != "policy_violation" {
			t.Errorf("%q leak verdict=%+v, want policy_violation", label, got)
		}
	}
	if got := ClassifyAccess(matrix, thing42, "anonymous", 403, false); got.Verdict != "as_expected" {
		t.Errorf("anonymous refusal=%+v, want as_expected", got)
	}
	if got := matrix.Expected("anonymous", "42"); got != Denied {
		t.Errorf("Expected(anonymous,42)=%q, want denied", got)
	}
	verdicts := VerdictsForExchange(matrix, own,
		exchange("anonymous", "GET", base+"/api/things/42", 200,
			`{"id":42,"secret":"a-secret"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Errorf("anonymous exchange verdicts=%+v, want policy_violation", verdicts)
	}
	// Unknown named and empty identities are not anonymous.
	for _, label := range []string{"mallory", ""} {
		if got := ClassifyAccess(matrix, thing42, label, 200, true); got.Verdict != "inconclusive" {
			t.Errorf("%q verdict=%+v, want inconclusive", label, got)
		}
		if got := matrix.Expected(label, "42"); got != "" {
			t.Errorf("Expected(%q,42)=%q, want unknown", label, got)
		}
	}

	// A shared object is allowed for anonymous even when
	// the roster lists only its owner (no shared cell was
	// ever built for a non-owner identity).
	shared := ownership.NewOwnershipMap()
	body := `{"id": 7, "caption": "public post"}`
	shared.Observe(exchange("alice", "GET", base+"/community/posts/7", 200, body, ""))
	shared.Observe(exchange("bob", "GET", base+"/community/posts/7", 200, body, ""))
	ownerOnly, err := BuildAccessMatrix(shared, []string{"alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post7 := objectOf(shared, "7")
	if got := ClassifyAccess(ownerOnly, post7, "anonymous", 200, true); got.Verdict != "as_expected" || got.Expected != Allowed {
		t.Errorf("anonymous shared verdict=%+v, want as_expected/allowed", got)
	}
	if got := ownerOnly.Expected("anonymous", "7"); got != Allowed {
		t.Errorf("Expected(anonymous,7)=%q, want allowed", got)
	}

	// An explicit anonymous override cell still wins over
	// the derived expectation.
	overridden, err := BuildAccessMatrix(own, []string{"alice", "bob"},
		[]models.PolicyOverride{
			{IdentityLabel: "anonymous", ObjectID: "42", Expected: Allowed},
		})
	if err != nil {
		t.Fatal(err)
	}
	if got := ClassifyAccess(overridden, thing42, "anonymous", 200, true); got.Verdict != "as_expected" {
		t.Errorf("anonymous override verdict=%+v, want as_expected", got)
	}
}

// The same bare ID learned from a list by alice and from
// the detail endpoint by bob: a list response naming the
// ID is explained directly by alice's list object and
// only via the collection bridge by bob's detail object.
// Picking the first explained candidate (bob, registered
// first) read bob's receipt of alice's object as
// as_expected. Direct explanation must win; the detail
// response still belongs to bob's object.
func TestReview20261226DirectFamilyBeatsBridgeNamesake(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Register(models.OwnedObject{
		ObjectID: "42", OwnerLabel: "bob",
		SourceEndpoint: "GET " + base + "/api/things/42",
	})
	own.Register(models.OwnedObject{
		ObjectID: "42", OwnerLabel: "alice",
		SourceEndpoint: "GET " + base + "/api/things",
	})
	matrix, err := BuildAccessMatrix(own, []string{"alice", "bob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := VerdictsForExchange(matrix, own,
		exchange("bob", "GET", base+"/api/things", 200,
			`[{"id":42,"secret":"a-secret"}]`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Fatalf("list verdicts=%+v, want one policy_violation", verdicts)
	}
	verdicts = VerdictsForExchange(matrix, own,
		exchange("bob", "GET", base+"/api/things/42", 200,
			`{"id":42,"secret":"b-secret"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("detail verdicts=%+v, want one as_expected", verdicts)
	}
	verdicts = VerdictsForExchange(matrix, own,
		exchange("alice", "GET", base+"/api/things", 200,
			`[{"id":42,"secret":"a-secret"}]`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("owner list verdicts=%+v, want one as_expected", verdicts)
	}
}

// Method padding other modules trim (format and control
// characters) must not turn an OPTIONS/TRACE refusal into
// enforcement evidence.
func TestReview20261226PaddedNonAccessMethodDemoted(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{
		"\u200bOPTIONS", "\x00TRACE", " CONNECT\t", "options",
	} {
		verdicts := VerdictsForExchange(matrix, own,
			exchange("bob", method, base+"/api/things/42", 403,
				`{"error":"no"}`, ""))
		if len(verdicts) != 1 || verdicts[0].Verdict != "inconclusive" {
			t.Errorf("method %q verdicts=%+v, want one inconclusive",
				method, verdicts)
		}
	}
	// A real access method refused is still enforcement.
	verdicts := VerdictsForExchange(matrix, own,
		exchange("bob", "GET", base+"/api/things/42", 403,
			`{"error":"no"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("GET verdicts=%+v, want as_expected", verdicts)
	}
}
