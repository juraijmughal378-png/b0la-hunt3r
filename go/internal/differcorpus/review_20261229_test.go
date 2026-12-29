package differcorpus

// Adversarial review 2026-12-29 (lane U): Summary
// clamped the headline failure directions (2026-12-28)
// but rendered the Failures list verbatim, so a
// hand-built report could print FAIL lines that its
// own clamped headline refutes: failures beside an
// all-passed headline, more FAIL lines than failures,
// or a "FAIL" whose expected and actual agree. The
// scorecard must not claim failures it just clamped
// away.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

func review20261229FailLines(summary string) int {
	n := 0
	for _, line := range strings.Split(summary, "\n") {
		if strings.HasPrefix(line, "  FAIL ") {
			n++
		}
	}
	return n
}

func TestReview20261229SummaryFailLinesBounded(t *testing.T) {
	realFailure := Result{
		PairID: "pair-real", Profile: differ.ProfileJSON,
		Kind: KindPrivateDifference, ExpectedEqual: false, ActualEqual: true,
	}
	notFailure := Result{
		PairID: "pair-agree", Profile: differ.ProfileJSON,
		Kind: KindDynamicOnly, ExpectedEqual: true, ActualEqual: true,
	}

	// All passed: no FAIL line may survive the headline.
	summary := Report{Total: 1, Passed: 1, Failures: []Result{realFailure}}.Summary()
	if got := review20261229FailLines(summary); got != 0 {
		t.Errorf("all-passed summary renders %d FAIL lines:\n%s", got, summary)
	}
	// More listed failures than failures: cap at
	// Total-Passed, keeping input order.
	summary = Report{Total: 2, Passed: 1, Failures: []Result{
		realFailure,
		{PairID: "pair-extra-1", Profile: differ.ProfileJSON, Kind: KindDynamicOnly, ExpectedEqual: true, ActualEqual: false},
		{PairID: "pair-extra-2", Profile: differ.ProfileJSON, Kind: KindDynamicOnly, ExpectedEqual: true, ActualEqual: false},
	}}.Summary()
	if got := review20261229FailLines(summary); got != 1 {
		t.Errorf("summary renders %d FAIL lines for 1 failure:\n%s", got, summary)
	}
	if !strings.Contains(summary, "FAIL pair-real") || strings.Contains(summary, "pair-extra") {
		t.Errorf("summary kept the wrong FAIL lines:\n%s", summary)
	}
	// A listed entry whose expected and actual agree is
	// not a failure and must not consume the budget.
	summary = Report{Total: 1, Passed: 0, Failures: []Result{notFailure, realFailure}}.Summary()
	if got := review20261229FailLines(summary); got != 1 {
		t.Errorf("summary renders %d FAIL lines for 1 real failure:\n%s", got, summary)
	}
	if strings.Contains(summary, "pair-agree") || !strings.Contains(summary, "FAIL pair-real") {
		t.Errorf("summary rendered the non-failure instead of the failure:\n%s", summary)
	}

	// Positive controls: a real scored report still
	// lists its failure, and the built-in corpus
	// summary lists none.
	pair := Corpus()[0]
	pair.ExpectEqual = false
	pair.Kind = KindPrivateDifference
	summary = Score([]Pair{pair}).Summary()
	if got := review20261229FailLines(summary); got != 1 ||
		!strings.Contains(summary, "FAIL "+pair.ID) {
		t.Errorf("real failure missing from summary:\n%s", summary)
	}
	if got := review20261229FailLines(ScoreCorpus().Summary()); got != 0 {
		t.Errorf("corpus summary renders %d FAIL lines", got)
	}
}
