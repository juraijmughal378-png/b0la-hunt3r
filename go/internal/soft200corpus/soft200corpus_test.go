package soft200corpus

import (
	"math"
	"reflect"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soft200"
)

func TestCorpusSizeAndLabels(t *testing.T) {
	cases := Corpus()
	if len(cases) < 40 {
		t.Fatalf("corpus has %d cases, want at least 40", len(cases))
	}
	seen := map[string]bool{}
	families := map[Family]int{}
	for _, c := range cases {
		if c.ID == "" {
			t.Fatal("case with empty ID")
		}
		if seen[c.ID] {
			t.Fatalf("duplicate case ID %q", c.ID)
		}
		seen[c.ID] = true
		if c.Rationale == "" {
			t.Fatalf("case %q has no rationale", c.ID)
		}
		if c.ExpectedRule == "" {
			t.Fatalf("case %q has no expected rule", c.ID)
		}
		switch c.ExpectedVerdict {
		case soft200.Enforced, soft200.Bypassed, soft200.Inconclusive:
		default:
			t.Fatalf("case %q has unknown expected verdict %q", c.ID, c.ExpectedVerdict)
		}
		families[c.Family]++
	}
	// Every family the corpus is required to cover must be
	// present with more than a token case. Batch patterns
	// are intentionally absent: they are judged by
	// soft200.JudgeBatch, not JudgeEnforcement.
	for _, fam := range []Family{
		FamilySoft200Error, FamilyGraphQLError, FamilyEmptyResult,
		FamilyIdenticalPrivate, FamilyGenericIdentical,
		FamilyRefusalWithData, FamilyWeakCanary,
	} {
		if families[fam] < 3 {
			t.Fatalf("family %q has %d cases, want at least 3 (all families: %v)",
				fam, families[fam], families)
		}
	}
}

func TestCorpusAllCasesMatchExpected(t *testing.T) {
	for _, c := range Corpus() {
		t.Run(c.ID, func(t *testing.T) {
			got := soft200.JudgeEnforcement(soft200.Input{
				Owner: c.Owner, Cross: c.Cross, Canary: c.Canary,
			})
			if got.Verdict != c.ExpectedVerdict ||
				got.Rule != c.ExpectedRule ||
				got.Soft200 != c.ExpectedSoft200 {
				t.Fatalf("judge = %s/%s/soft200=%v (%s), want %s/%s/soft200=%v\nrationale: %s",
					got.Verdict, got.Rule, got.Soft200, got.Reason,
					c.ExpectedVerdict, c.ExpectedRule, c.ExpectedSoft200,
					c.Rationale)
			}
		})
	}
}

func TestScoreCorpusPerfectAndDeterministic(t *testing.T) {
	rep := Score()
	if rep.Total != len(Corpus()) {
		t.Fatalf("Score total = %d, corpus = %d", rep.Total, len(Corpus()))
	}
	if len(rep.Mismatches) != 0 {
		t.Fatalf("Score mismatches = %+v, want none", rep.Mismatches)
	}
	if rep.Correct != rep.Total || rep.VerdictCorrect != rep.Total {
		t.Fatalf("correct = %d verdictCorrect = %d total = %d, want all correct",
			rep.Correct, rep.VerdictCorrect, rep.Total)
	}
	if rep.Accuracy != 1 || rep.VerdictAccuracy != 1 {
		t.Fatalf("accuracy = %v verdictAccuracy = %v, want 1/1",
			rep.Accuracy, rep.VerdictAccuracy)
	}
	// Confusion diagonal must account for every case and
	// every off-diagonal cell must be zero.
	c := rep.Confusion
	diag := c.ExpectedEnforcedGotEnforced +
		c.ExpectedBypassedGotBypassed +
		c.ExpectedInconclusiveGotInconclusive
	if diag != rep.Total {
		t.Fatalf("confusion diagonal = %d, want total %d (%+v)", diag, rep.Total, c)
	}
	off := c.ExpectedEnforcedGotBypassed + c.ExpectedEnforcedGotInconclusive +
		c.ExpectedBypassedGotEnforced + c.ExpectedBypassedGotInconclusive +
		c.ExpectedInconclusiveGotEnforced + c.ExpectedInconclusiveGotBypassed
	if off != 0 {
		t.Fatalf("confusion off-diagonal = %d, want 0 (%+v)", off, c)
	}
	// Per-family tallies sum to the total and are sorted.
	sum := 0
	for i, fs := range rep.ByFamily {
		sum += fs.Total
		if fs.Correct != fs.Total || fs.Accuracy != 1 {
			t.Fatalf("family %q = %+v, want all correct", fs.Family, fs)
		}
		if i > 0 && rep.ByFamily[i-1].Family >= fs.Family {
			t.Fatalf("ByFamily not sorted: %q before %q",
				rep.ByFamily[i-1].Family, fs.Family)
		}
	}
	if sum != rep.Total {
		t.Fatalf("ByFamily totals sum = %d, want %d", sum, rep.Total)
	}
	if again := Score(); !reflect.DeepEqual(rep, again) {
		t.Fatalf("Score not deterministic:\n%+v\nvs\n%+v", rep, again)
	}
}

// TestScoreMath hand-counts a small set with deliberately
// wrong labels so every confusion direction and the
// accuracy arithmetic are checked against known numbers,
// not against the corpus labels themselves.
func TestScoreMath(t *testing.T) {
	owner := soft200.Response{Status: 200, Body: `{"id":42,"owner":"alice","note":"private diary entry","balance":1234}`}
	resp := func(status int, body string) soft200.Response {
		return soft200.Response{Status: status, Body: body}
	}
	cases := []Case{
		// Judge: enforced/soft200_error_body. Label correct.
		{ID: "ok-enforced", Family: FamilySoft200Error, Owner: owner,
			Cross:           resp(200, `{"error":"forbidden"}`),
			ExpectedVerdict: soft200.Enforced,
			ExpectedRule:    soft200.RuleSoft200Error, ExpectedSoft200: true},
		// Judge: bypassed/identical_private_body. Label
		// wrong verdict (expected enforced): off-diagonal
		// ExpectedEnforcedGotBypassed.
		{ID: "wrong-verdict", Family: FamilyIdenticalPrivate, Owner: owner,
			Cross:           resp(200, owner.Body),
			ExpectedVerdict: soft200.Enforced,
			ExpectedRule:    soft200.RuleSoft200Error, ExpectedSoft200: true},
		// Judge: enforced/empty_result. Label right verdict,
		// wrong rule: verdict-correct but not correct.
		{ID: "wrong-rule", Family: FamilyEmptyResult, Owner: owner,
			Cross:           resp(200, `{}`),
			ExpectedVerdict: soft200.Enforced,
			ExpectedRule:    soft200.RuleSoft200Error, ExpectedSoft200: true},
		// Judge: inconclusive/unproven_2xx. Label correct.
		{ID: "ok-inconclusive", Family: FamilyUnproven, Owner: owner,
			Cross:           resp(200, `{"id":99,"owner":"bob","note":"bob private note"}`),
			ExpectedVerdict: soft200.Inconclusive,
			ExpectedRule:    soft200.RuleUnproven2xx},
		// Judge: enforced/refused_status. Label expected
		// bypassed: off-diagonal ExpectedBypassedGotEnforced.
		{ID: "wrong-bypassed", Family: FamilyRefusedStatus, Owner: owner,
			Cross:           resp(403, `{"error":"forbidden"}`),
			ExpectedVerdict: soft200.Bypassed,
			ExpectedRule:    soft200.RuleIdenticalBody},
	}
	rep := ScoreCases(cases)
	if rep.Total != 5 || rep.Correct != 2 || rep.VerdictCorrect != 3 {
		t.Fatalf("total/correct/verdictCorrect = %d/%d/%d, want 5/2/3 (%+v)",
			rep.Total, rep.Correct, rep.VerdictCorrect, rep)
	}
	if math.Abs(rep.Accuracy-0.4) > 1e-12 {
		t.Fatalf("accuracy = %v, want 0.4", rep.Accuracy)
	}
	if math.Abs(rep.VerdictAccuracy-0.6) > 1e-12 {
		t.Fatalf("verdictAccuracy = %v, want 0.6", rep.VerdictAccuracy)
	}
	wantConfusion := Confusion{
		ExpectedEnforcedGotEnforced:         2, // ok-enforced, wrong-rule
		ExpectedEnforcedGotBypassed:         1, // wrong-verdict
		ExpectedBypassedGotEnforced:         1, // wrong-bypassed
		ExpectedInconclusiveGotInconclusive: 1, // ok-inconclusive
	}
	if rep.Confusion != wantConfusion {
		t.Fatalf("confusion = %+v, want %+v", rep.Confusion, wantConfusion)
	}
	if len(rep.Mismatches) != 3 {
		t.Fatalf("mismatches = %+v, want 3", rep.Mismatches)
	}
	// Mismatches follow input order.
	wantIDs := []string{"wrong-verdict", "wrong-rule", "wrong-bypassed"}
	for i, id := range wantIDs {
		if rep.Mismatches[i].ID != id {
			t.Fatalf("mismatch[%d] = %q, want %q", i, rep.Mismatches[i].ID, id)
		}
	}
	if m := rep.Mismatches[0]; m.ExpectedVerdict != soft200.Enforced ||
		m.GotVerdict != soft200.Bypassed ||
		m.GotRule != soft200.RuleIdenticalBody {
		t.Fatalf("wrong-verdict mismatch = %+v", m)
	}
	// One case per family here: families with a correct
	// case score 1, the rest 0.
	for _, fs := range rep.ByFamily {
		if fs.Total != 1 {
			t.Fatalf("family %q total = %d, want 1", fs.Family, fs.Total)
		}
		wantAcc := 0.0
		if fs.Family == FamilySoft200Error || fs.Family == FamilyUnproven {
			wantAcc = 1
		}
		if fs.Accuracy != wantAcc {
			t.Fatalf("family %q accuracy = %v, want %v", fs.Family, fs.Accuracy, wantAcc)
		}
	}
	if again := ScoreCases(cases); !reflect.DeepEqual(rep, again) {
		t.Fatal("ScoreCases not deterministic")
	}
}

func TestScoreEmpty(t *testing.T) {
	rep := ScoreCases(nil)
	if rep.Total != 0 || rep.Correct != 0 || rep.Accuracy != 0 ||
		rep.VerdictAccuracy != 0 || len(rep.Mismatches) != 0 ||
		len(rep.ByFamily) != 0 || rep.Confusion != (Confusion{}) {
		t.Fatalf("empty score = %+v, want all zero", rep)
	}
}

func TestCorpusReturnsFreshSlice(t *testing.T) {
	first := Corpus()
	first[0].ID = "mutated"
	if Corpus()[0].ID == "mutated" {
		t.Fatal("Corpus must return a fresh slice per call")
	}
}
