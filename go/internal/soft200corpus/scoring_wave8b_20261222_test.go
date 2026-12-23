package soft200corpus

// Scoring-edge hardening (2026-12-22, wave8B):
// a case whose ExpectedVerdict is outside the judge
// vocabulary ("bogus", "", a capitalised spelling)
// must not vanish from the confusion matrix — before
// this wave 3 of 5 such cases were counted in Total,
// Accuracy and Mismatches yet in no confusion cell,
// so the matrix silently summed to less than Total.
// Validate (the differcorpus counterpart this package
// lacked) rejects that shape up front, and the
// arbitrary-family ordering ScoreCases already
// promised is pinned.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soft200"
)

func wave8BOwner() soft200.Response {
	return soft200.Response{Status: 200,
		Body: `{"id":42,"owner":"alice","note":"private diary entry","balance":1234}`}
}

func wave8BCase(id string, family Family, verdict soft200.Verdict) Case {
	return Case{
		ID: id, Family: family, Owner: wave8BOwner(),
		Cross:           soft200.Response{Status: 200, Body: `{"error":"forbidden"}`},
		ExpectedVerdict: verdict,
		ExpectedRule:    soft200.RuleSoft200Error,
		ExpectedSoft200: true,
	}
}

func wave8BConfusionSum(c Confusion) int {
	return c.ExpectedEnforcedGotEnforced +
		c.ExpectedEnforcedGotBypassed +
		c.ExpectedEnforcedGotInconclusive +
		c.ExpectedBypassedGotEnforced +
		c.ExpectedBypassedGotBypassed +
		c.ExpectedBypassedGotInconclusive +
		c.ExpectedInconclusiveGotEnforced +
		c.ExpectedInconclusiveGotBypassed +
		c.ExpectedInconclusiveGotInconclusive +
		c.ExpectedUnknown
}

// Unknown expected verdicts are counted, never
// dropped: the confusion cells plus ExpectedUnknown
// account for every case, the cases still mismatch
// (an unknown label can never be correct), and
// accuracy keeps them in the denominator.
func TestScoreCasesWave8BUnknownVerdictNotDropped(t *testing.T) {
	rep := ScoreCases([]Case{
		wave8BCase("ok", FamilySoft200Error, soft200.Enforced),
		wave8BCase("bogus", Family("zzz"), soft200.Verdict("bogus")),
		wave8BCase("empty-verdict", Family(""), soft200.Verdict("")),
		wave8BCase("capitalised", FamilySoft200Error, soft200.Verdict("Enforced")),
		wave8BCase("ok-again", FamilySoft200Error, soft200.Enforced),
	})
	if rep.Total != 5 || rep.Correct != 2 || rep.VerdictCorrect != 2 {
		t.Fatalf("total/correct/verdictCorrect = %d/%d/%d, want 5/2/2 (%+v)",
			rep.Total, rep.Correct, rep.VerdictCorrect, rep)
	}
	if rep.Confusion.ExpectedUnknown != 3 {
		t.Errorf("ExpectedUnknown = %d, want 3 (%+v)",
			rep.Confusion.ExpectedUnknown, rep.Confusion)
	}
	if sum := wave8BConfusionSum(rep.Confusion); sum != rep.Total {
		t.Errorf("confusion sum = %d, want total %d (%+v)",
			sum, rep.Total, rep.Confusion)
	}
	if rep.Accuracy != 0.4 || rep.VerdictAccuracy != 0.4 {
		t.Errorf("accuracy/verdictAccuracy = %v/%v, want 0.4/0.4",
			rep.Accuracy, rep.VerdictAccuracy)
	}
	// Mismatches keep input order and carry the unknown
	// label verbatim, so the bad label is findable.
	wantIDs := []string{"bogus", "empty-verdict", "capitalised"}
	if len(rep.Mismatches) != len(wantIDs) {
		t.Fatalf("mismatches = %+v, want %v", rep.Mismatches, wantIDs)
	}
	for i, id := range wantIDs {
		if rep.Mismatches[i].ID != id {
			t.Errorf("mismatch[%d] = %q, want %q", i, rep.Mismatches[i].ID, id)
		}
	}
	if rep.Mismatches[0].ExpectedVerdict != soft200.Verdict("bogus") ||
		rep.Mismatches[0].GotVerdict != soft200.Enforced {
		t.Errorf("bogus mismatch = %+v", rep.Mismatches[0])
	}
	// The built-in corpus has no unknown labels.
	if got := Score().Confusion.ExpectedUnknown; got != 0 {
		t.Errorf("corpus ExpectedUnknown = %d, want 0", got)
	}
}

// Validate mirrors differcorpus.Validate: unique
// non-empty IDs, a known family, a known expected
// verdict and a non-empty expected rule. A wrong but
// well-formed label still validates — judging labels
// is ScoreCases' job, not Validate's.
func TestValidateWave8B(t *testing.T) {
	if err := Validate(Corpus()); err != nil {
		t.Fatalf("Validate(Corpus()) = %v, want nil", err)
	}
	if err := Validate(nil); err != nil {
		t.Errorf("Validate(nil) = %v, want nil", err)
	}
	// Deliberately mislabelled but well-formed: passes.
	wrong := wave8BCase("wrong", FamilySoft200Error, soft200.Bypassed)
	if err := Validate([]Case{wrong}); err != nil {
		t.Errorf("Validate(mislabelled) = %v, want nil", err)
	}

	mutate := func(fn func(*Case)) []Case {
		c := wave8BCase("x", FamilySoft200Error, soft200.Enforced)
		fn(&c)
		return []Case{c}
	}
	cases := []struct {
		name  string
		cases []Case
	}{
		{"empty id", mutate(func(c *Case) { c.ID = "" })},
		{"whitespace id", mutate(func(c *Case) { c.ID = " \t" })},
		{"duplicate id", []Case{
			wave8BCase("dup", FamilySoft200Error, soft200.Enforced),
			wave8BCase("dup", FamilyEmptyResult, soft200.Enforced)}},
		{"ids collide after trim", []Case{
			wave8BCase("dup", FamilySoft200Error, soft200.Enforced),
			wave8BCase(" dup ", FamilyEmptyResult, soft200.Enforced)}},
		{"unknown family", mutate(func(c *Case) { c.Family = Family("mystery") })},
		{"empty family", mutate(func(c *Case) { c.Family = "" })},
		{"unknown verdict", mutate(func(c *Case) {
			c.ExpectedVerdict = soft200.Verdict("bogus")
		})},
		{"empty verdict", mutate(func(c *Case) { c.ExpectedVerdict = "" })},
		{"capitalised verdict", mutate(func(c *Case) {
			c.ExpectedVerdict = soft200.Verdict("Enforced")
		})},
		{"empty rule", mutate(func(c *Case) { c.ExpectedRule = "" })},
		{"whitespace rule", mutate(func(c *Case) { c.ExpectedRule = " " })},
	}
	for _, c := range cases {
		if err := Validate(c.cases); err == nil {
			t.Errorf("%s: Validate = nil, want error", c.name)
		}
	}
}

// Families outside the built-in set are still scored
// (ScoreCases takes arbitrary labelled sets): they
// appear in ByFamily in byte-sorted order, "" first,
// with their own accuracy, deterministically.
func TestScoreCasesWave8BArbitraryFamilyOrder(t *testing.T) {
	cases := []Case{
		wave8BCase("z", Family("zzz"), soft200.Enforced),
		wave8BCase("e", Family(""), soft200.Enforced),
		wave8BCase("a", Family("Alpha"), soft200.Bypassed),
		wave8BCase("s", FamilySoft200Error, soft200.Enforced),
	}
	want := []Family{Family(""), Family("Alpha"), FamilySoft200Error, Family("zzz")}
	for run := 0; run < 5; run++ {
		rep := ScoreCases(cases)
		if len(rep.ByFamily) != len(want) {
			t.Fatalf("ByFamily = %+v", rep.ByFamily)
		}
		sum := 0
		for i, fam := range want {
			if rep.ByFamily[i].Family != fam {
				t.Fatalf("run %d ByFamily[%d] = %q, want %q",
					run, i, rep.ByFamily[i].Family, fam)
			}
			sum += rep.ByFamily[i].Total
		}
		if sum != rep.Total {
			t.Errorf("run %d ByFamily sum = %d, want total %d", run, sum, rep.Total)
		}
		// "Alpha" is mislabelled (judge: enforced), the
		// rest correct: per-family accuracy reflects it.
		if rep.ByFamily[1].Accuracy != 0 || rep.ByFamily[0].Accuracy != 1 {
			t.Errorf("run %d family accuracies = %+v", run, rep.ByFamily)
		}
	}
}
