package packnegtest

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func confirmed() PackFinding {
	return PackFinding{
		Title:      "BOLA: bob accessed alice's private object",
		Verdict:    "CONFIRMED",
		Reportable: true,
		Rule:       "canary_marker_match",
		Method:     "GET",
		URL:        "https://lab.example.com/api/v1/orders/42",
		Owner:      "alice",
		Attacker:   "bob",
	}
}

func confirmedPack() evidence.Pack {
	return evidence.Pack{Contract: proofcontract.Pack{
		Finding:    proofcontract.Finding{Title: "BOLA: bob accessed alice's private object", Severity: "high"},
		Identities: proofcontract.Identities{Owner: "alice", AccessedAs: "bob"},
		Exchanges: []proofcontract.Exchange{
			{Role: proofcontract.RoleOwnerBaseline, Identity: "alice", Method: "GET", URL: "https://lab.example.com/api/v1/orders/42", Status: 200},
			{Role: proofcontract.RoleAccessed, Identity: "bob", Method: "GET", URL: "https://lab.example.com/api/v1/orders/42", Status: 200},
			{Role: proofcontract.RoleReproduction, Identity: "bob", Method: "GET", URL: "https://lab.example.com/api/v1/orders/42", Status: 200},
		},
		Oracle:       proofcontract.Oracle{Verdict: proofcontract.VerdictConfirmed, Rule: "canary_marker_match"},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
	}}
}

func TestConfirmedConverts(t *testing.T) {
	res := Convert([]PackFinding{confirmed()})
	if len(res.Skipped) != 0 {
		t.Fatalf("skipped = %+v, want none", res.Skipped)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(res.Findings))
	}
	f := res.Findings[0]
	if f.Method != "GET" || f.URLTemplate != "/api/v1/orders/42" ||
		f.Owner != "alice" || f.Attacker != "bob" || f.ObjectID != "" {
		t.Fatalf("converted finding = %+v", f)
	}
}

func TestConfirmedPackConvertsAndGeneratesSuite(t *testing.T) {
	suite, res, err := GenerateFromPacks([]evidence.Pack{confirmedPack()}, negtest.Options{})
	if err != nil {
		t.Fatalf("GenerateFromPacks: %v (skipped %+v)", err, res.Skipped)
	}
	if len(suite.Cases) != 1 {
		t.Fatalf("cases = %d, want 1", len(suite.Cases))
	}
	c := suite.Cases[0]
	if c.Path != "/api/v1/orders/42" || c.Owner != "alice" || c.Attacker != "bob" {
		t.Fatalf("case = %+v", c)
	}
	// Owner baseline used the same method, so its 200 status
	// becomes the positive-control expectation.
	if !reflect.DeepEqual(c.OwnerStatuses, []int{200}) {
		t.Fatalf("owner statuses = %v, want [200]", c.OwnerStatuses)
	}
	for name, artefact := range map[string]string{
		"GoTest": suite.GoTest, "ShellScript": suite.ShellScript, "Manifest": suite.Manifest,
	} {
		if artefact == "" || !strings.Contains(artefact, "/api/v1/orders/42") {
			t.Fatalf("%s artefact empty or missing path:\n%s", name, artefact)
		}
		if strings.Contains(artefact, "lab.example.com") {
			t.Fatalf("%s artefact embeds the pack host; base URL must come from the environment", name)
		}
	}
}

func TestNonConfirmedSkippedWithReasons(t *testing.T) {
	notConfirmed := confirmed()
	notConfirmed.Verdict = "NOT_CONFIRMED"
	notConfirmed.Rule = "access_refused"
	inconclusive := confirmed()
	inconclusive.Verdict = "INCONCLUSIVE"
	inconclusive.Rule = "transport_error"
	shared := confirmed()
	shared.SharedDowngraded = true
	shared.Rule = "shared_baseline"
	sharedByRule := confirmed()
	sharedByRule.Rule = "shared_baseline"
	notReportable := confirmed()
	notReportable.Reportable = false
	unknown := confirmed()
	unknown.Verdict = "PROBABLY"
	missing := confirmed()
	missing.Verdict = ""

	inputs := []PackFinding{notConfirmed, inconclusive, shared, sharedByRule, notReportable, unknown, missing}
	res := Convert(inputs)
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v, want none", res.Findings)
	}
	if len(res.Skipped) != len(inputs) {
		t.Fatalf("skipped = %d, want %d", len(res.Skipped), len(inputs))
	}
	wantSub := []string{"NOT_CONFIRMED", "INCONCLUSIVE", "shared-downgraded",
		"shared-downgraded", "not reportable", "unknown verdict", "missing verdict"}
	for i, s := range res.Skipped {
		if s.Index != i {
			t.Fatalf("skipped[%d].Index = %d", i, s.Index)
		}
		if !strings.Contains(s.Reason, wantSub[i]) {
			t.Fatalf("skipped[%d].Reason = %q, want substring %q", i, s.Reason, wantSub[i])
		}
	}
	// Rule names ride along where they decided the verdict.
	if !strings.Contains(res.Skipped[0].Reason, "access_refused") {
		t.Fatalf("reason should name the rule: %q", res.Skipped[0].Reason)
	}
}

func TestPackVerdictSpellingsSkipped(t *testing.T) {
	for verdict, want := range map[string]string{
		proofcontract.VerdictRefused:      "NOT_CONFIRMED",
		proofcontract.VerdictInconclusive: "INCONCLUSIVE",
	} {
		pack := confirmedPack()
		pack.Contract.Oracle.Verdict = verdict
		res := Convert([]PackFinding{FromPack(pack)})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
			!strings.Contains(res.Skipped[0].Reason, want) {
			t.Fatalf("verdict %q: result = %+v", verdict, res)
		}
	}
	// Confirmed pack without a second reproduction is not
	// reportable and must not convert.
	pack := confirmedPack()
	pack.Contract.Reproduction = proofcontract.Reproduction{Runs: 1, SecondRunConfirmed: false}
	res := Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "not reportable") {
		t.Fatalf("unreproduced pack: result = %+v", res)
	}
	// A pack with no accessed exchange has no method/path to
	// convert; nothing is borrowed from the reproduction.
	pack = confirmedPack()
	pack.Contract.Exchanges = pack.Contract.Exchanges[:1]
	res = Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "missing method") {
		t.Fatalf("pack without accessed exchange: result = %+v", res)
	}
}

func TestMissingFieldsSkippedNeverGuessed(t *testing.T) {
	noMethod := confirmed()
	noMethod.Method = " "
	noPath := confirmed()
	noPath.URL = ""
	noOwner := confirmed()
	noOwner.Owner = ""
	noAttacker := confirmed()
	noAttacker.Attacker = ""
	sameIdentity := confirmed()
	sameIdentity.Attacker = "Alice"
	query := confirmed()
	query.URL = "https://lab.example.com/api/v1/orders/42?expand=items"
	objectIDAlone := confirmed()
	objectIDAlone.ObjectID = "42"
	badIdentity := confirmed()
	badIdentity.Owner = "alice@example.com"

	inputs := []PackFinding{noMethod, noPath, noOwner, noAttacker,
		sameIdentity, query, objectIDAlone, badIdentity}
	res := Convert(inputs)
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v, want none (nothing may be guessed)", res.Findings)
	}
	wantSub := []string{"missing method", "missing path", "missing owner",
		"missing attacker", "same identity", "query string",
		"never guessed", "negtest validation"}
	if len(res.Skipped) != len(wantSub) {
		t.Fatalf("skipped = %+v", res.Skipped)
	}
	for i, s := range res.Skipped {
		if !strings.Contains(s.Reason, wantSub[i]) {
			t.Fatalf("skipped[%d].Reason = %q, want substring %q", i, s.Reason, wantSub[i])
		}
	}
}

func TestExplicitTemplateAndObjectIDConvert(t *testing.T) {
	in := confirmed()
	in.URL = ""
	in.URLTemplate = "/api/v1/orders/{id}"
	in.ObjectID = "42"
	in.Method = "delete"
	in.OwnerStatus = 204
	suite, res, err := Generate([]PackFinding{in}, negtest.Options{})
	if err != nil {
		t.Fatalf("Generate: %v (skipped %+v)", err, res.Skipped)
	}
	c := suite.Cases[0]
	if c.Method != "DELETE" || c.Path != "/api/v1/orders/42" ||
		!reflect.DeepEqual(c.OwnerStatuses, []int{204}) {
		t.Fatalf("case = %+v", c)
	}
	// A non-2xx owner status cannot form a positive control.
	in.OwnerStatus = 404
	res = Convert([]PackFinding{in})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "not 2xx") {
		t.Fatalf("non-2xx owner status: result = %+v", res)
	}
}

func TestBaselineStatusOnlyWhenSameMethod(t *testing.T) {
	pack := confirmedPack()
	// Accessed is a DELETE; the GET baseline's 200 must not
	// become the DELETE positive-control expectation.
	pack.Contract.Exchanges[1].Method = "DELETE"
	pack.Contract.Exchanges[2].Method = "DELETE"
	f := FromPack(pack)
	if f.OwnerStatus != 0 {
		t.Fatalf("OwnerStatus = %d, want 0 (baseline method differs)", f.OwnerStatus)
	}
	res := Convert([]PackFinding{f})
	if len(res.Findings) != 1 || len(res.Findings[0].OwnerStatuses) != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestDuplicatesAndEnvCollisionsSkipped(t *testing.T) {
	dup := confirmed()
	collide := confirmed()
	collide.URL = "https://lab.example.com/api/v1/invoices/7"
	collide.Owner = "alice-b"
	collide.Attacker = "alice_b"
	// alice-b/alice_b collide with each other inside one
	// finding; negtest's own check rejects it per finding.
	res := Convert([]PackFinding{confirmed(), dup, collide})
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v, want exactly 1", res.Findings)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("skipped = %+v, want 2", res.Skipped)
	}
	joined := res.Skipped[0].Reason + " | " + res.Skipped[1].Reason
	if !strings.Contains(joined, "duplicate") {
		t.Fatalf("skip reasons = %q, want a duplicate reason", joined)
	}
}

func TestDeterminism(t *testing.T) {
	a := confirmed()
	b := confirmed()
	b.Method = "PUT"
	b.URL = "https://lab.example.com/api/v1/orders/42"
	b.RequestBody = `{"note":"test"}`
	c := confirmed()
	c.URL = "https://lab.example.com/api/v1/invoices/7"
	c.Owner, c.Attacker = "carol", "dave"
	skippedIn := confirmed()
	skippedIn.Verdict = "INCONCLUSIVE"

	suite1, res1, err := Generate([]PackFinding{a, b, c, skippedIn}, negtest.Options{})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	suite2, res2, err := Generate([]PackFinding{skippedIn, c, b, a}, negtest.Options{})
	if err != nil {
		t.Fatalf("Generate shuffled: %v", err)
	}
	if !reflect.DeepEqual(res1.Findings, res2.Findings) {
		t.Fatalf("findings differ by input order:\n%+v\n%+v", res1.Findings, res2.Findings)
	}
	if suite1.GoTest != suite2.GoTest || suite1.ShellScript != suite2.ShellScript ||
		suite1.Manifest != suite2.Manifest {
		t.Fatal("suite artefacts differ by input order")
	}
	if len(suite1.Cases) != 3 {
		t.Fatalf("cases = %d, want 3", len(suite1.Cases))
	}
	if len(res1.Skipped) != 1 || len(res2.Skipped) != 1 ||
		res1.Skipped[0].Reason != res2.Skipped[0].Reason {
		t.Fatalf("skipped = %+v / %+v", res1.Skipped, res2.Skipped)
	}
	// Inputs are never mutated.
	if a.EnforcedStatuses != nil || b.OwnerStatus != 0 {
		t.Fatal("input mutated")
	}
}

func TestGenerateAllSkippedErrors(t *testing.T) {
	in := confirmed()
	in.Verdict = "NOT_CONFIRMED"
	suite, res, err := Generate([]PackFinding{in}, negtest.Options{})
	if err == nil {
		t.Fatal("Generate with zero convertible findings must error, not emit an empty suite")
	}
	if len(suite.Cases) != 0 || suite.GoTest != "" {
		t.Fatalf("suite = %+v, want empty", suite)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Reason == "" {
		t.Fatalf("result = %+v, want the skip reason preserved", res)
	}
	if _, _, err := Generate(nil, negtest.Options{}); err == nil {
		t.Fatal("Generate(nil) must error")
	}
}
