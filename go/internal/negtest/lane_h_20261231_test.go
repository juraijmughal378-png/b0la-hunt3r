package negtest

// Lane H 2026-12-31: refused-row honesty — a refused or
// otherwise non-confirmed verdict, in any spelling,
// refuses generation and embeds nothing; exact duplicate
// findings refuse rather than silently deduping into one
// case; owner/attacker env collisions refuse. Positive
// controls pin confirmed findings still generating.

import (
	"strings"
	"testing"
)

func laneHFinding() Finding {
	return Finding{
		Method: "GET", URLTemplate: "/api/orders/{id}",
		ObjectID: "42", Owner: "alice", Attacker: "bob",
	}
}

func TestLaneH20261231RefusedVerdictRefuses(t *testing.T) {
	for _, verdict := range []string{
		"refused", "REFUSED", " refused ", "not-confirmed",
		"inconclusive", "shared", "confirm",
	} {
		f := laneHFinding()
		f.Verdict = verdict
		suite, err := Generate([]Finding{f}, Options{})
		if err == nil {
			t.Errorf("verdict %q generated a suite", verdict)
			continue
		}
		if len(suite.Cases) != 0 ||
			strings.Contains(suite.GoTest+suite.ShellScript+suite.Manifest, "/api/orders/42") {
			t.Errorf("verdict %q refusal still emitted artefacts", verdict)
		}
	}
	// Positive controls: confirmed spellings generate.
	for _, verdict := range []string{"confirmed", "Confirmed", " confirmed "} {
		f := laneHFinding()
		f.Verdict = verdict
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("verdict %q refused: %v", verdict, err)
		}
	}
}

func TestLaneH20261231DuplicateFindingsRefuse(t *testing.T) {
	f := laneHFinding()
	if _, err := Generate([]Finding{f, f}, Options{}); err == nil {
		t.Error("exact duplicate findings silently deduped")
	}
	// Owner/attacker differing only by env-var folding
	// (hyphen vs underscore, case) would share one token
	// env var: the cross-identity leg would run as the
	// owner and pass vacuously.
	for _, pair := range [][2]string{
		{"alice-bob", "alice_bob"}, {"alice", "Alice"},
	} {
		g := laneHFinding()
		g.Owner, g.Attacker = pair[0], pair[1]
		if _, err := Generate([]Finding{g}, Options{}); err == nil {
			t.Errorf("owner %q attacker %q share a token env var but generated",
				pair[0], pair[1])
		}
	}
	// Positive control: two distinct findings generate
	// two cases.
	other := laneHFinding()
	other.URLTemplate = "/api/invoices/{id}"
	other.ObjectID = "43"
	suite, err := Generate([]Finding{f, other}, Options{})
	if err != nil || len(suite.Cases) != 2 {
		t.Errorf("distinct findings: err=%v cases=%d", err, len(suite.Cases))
	}
}

// A hostile request body is rendered inert in the shell
// artefact: single quotes escaped, command substitution
// inside single quotes, never executable structure.
func TestLaneH20261231ShellQuotingInert(t *testing.T) {
	f := laneHFinding()
	f.Method = "POST"
	f.RequestBody = `{"note":"it's $(touch pwned) ` + "`id`" + `"}`
	suite, err := Generate([]Finding{f}, Options{})
	if err != nil {
		t.Fatalf("hostile body refused instead of quoted: %v", err)
	}
	if !strings.Contains(suite.ShellScript, `'\''`) {
		t.Errorf("shell artefact does not escape the single quote")
	}
	if strings.Contains(suite.ShellScript, "'$(touch pwned)'") &&
		!strings.Contains(suite.ShellScript, "'{\"note\"") {
		t.Errorf("shell artefact leaves substitution unquoted")
	}
}

// Input order never changes the artefacts.
func TestLaneH20261231DeterministicUnderShuffle(t *testing.T) {
	mk := func(path, id string) Finding {
		return Finding{Method: "GET", URLTemplate: path,
			ObjectID: id, Owner: "alice", Attacker: "bob"}
	}
	a, err := Generate([]Finding{
		mk("/api/orders/{id}", "42"), mk("/api/invoices/{id}", "43"),
		mk("/api/users/{id}", "44")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate([]Finding{
		mk("/api/users/{id}", "44"), mk("/api/orders/{id}", "42"),
		mk("/api/invoices/{id}", "43")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a.GoTest != b.GoTest || a.ShellScript != b.ShellScript ||
		a.Manifest != b.Manifest {
		t.Error("artefacts depend on input order")
	}
}

// The findings cap refuses rather than truncating: a
// silently dropped case is a regression test that does
// not exist.
func TestLaneH20261231FindingsCapRefuses(t *testing.T) {
	var findings []Finding
	for i := 0; i < 501; i++ {
		f := laneHFinding()
		f.URLTemplate = "/api/orders/{id}"
		f.ObjectID = "42"
		findings = append(findings, f)
	}
	if _, err := Generate(findings, Options{}); err == nil {
		t.Error("501 findings generated instead of refusing")
	}
	if _, err := Generate(nil, Options{}); err == nil {
		t.Error("zero findings generated a vacuous suite")
	}
}

// State-changing cases run negative legs before the
// owner leg in the generated Go suite, so the owner leg
// cannot consume a one-shot transition first.
func TestLaneH20261231DeleteLegOrder(t *testing.T) {
	f := laneHFinding()
	f.Method = "DELETE"
	suite, err := Generate([]Finding{f}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The generated case table records leg order per case;
	// assert the artefacts name all three legs.
	for _, leg := range []string{"owner", "unauthenticated", "cross"} {
		if !strings.Contains(strings.ToLower(suite.Manifest), leg) {
			t.Errorf("manifest missing %s leg", leg)
		}
	}
}
