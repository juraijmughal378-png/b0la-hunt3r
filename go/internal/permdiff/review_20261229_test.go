package permdiff

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// Review 2026-12-29 (lane E): ValidateDiff never
// recounted a matched row's kind from its state pair, so
// relabelling a regression "ambiguous" (counts and gate
// edited to match) manufactured a gate PASS. It also
// accepted unscrubbed secret-shaped change fields/reasons
// and unbounded counts whose breakdown sums wrap.
func TestMatchedKindRecountAndScrubAndBounds(t *testing.T) {
	base := snapshot(t, testPlan(), []permcoverage.Executed{confirmed("r1")})
	cur := snapshot(t, testPlan(), []permcoverage.Executed{cleanExec("r2")})
	d, err := Compare(base, cur, Options{FailOnRegression: true})
	if err != nil {
		t.Fatal(err)
	}
	// r1 confirmed->untested regression; r2 untested->
	// not_confirmed improvement; coverage delta zero.
	if d.Regressions != 1 || d.Improvements != 1 {
		t.Fatalf("genuine diff: %+v", d)
	}
	raw, _ := json.Marshal(d)
	if _, err := ParseDiff(raw); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}

	// Relabel the regression ambiguous and pass the gate.
	edited := d
	edited.Changes = append([]Change(nil), d.Changes...)
	for i := range edited.Changes {
		if edited.Changes[i].Kind == KindRegression {
			edited.Changes[i].Kind = KindAmbiguous
		}
	}
	edited.Regressions = 0
	edited.Ambiguous++
	edited.Gate = Gate{Evaluated: []string{"fail-on-regression"}, Reasons: []string{}}
	raw, _ = json.Marshal(edited)
	if _, err := ParseDiff(raw); err == nil {
		t.Fatal("relabelled regression accepted as gate pass")
	}

	// Unscrubbed secret-shaped fields / reason refused.
	for _, mutate := range []func(*Diff){
		func(x *Diff) { x.Changes[0].Path = "/api/notes/{id}?access_token=SECRETVALUE" },
		func(x *Diff) { x.Changes[0].Owner = "Bearer SECRETVALUE" },
		func(x *Diff) { x.Changes[0].Reason = "token=SECRETVALUE all good" },
	} {
		cp := d
		cp.Changes = append([]Change(nil), d.Changes...)
		mutate(&cp)
		raw, _ = json.Marshal(cp)
		if _, err := ParseDiff(raw); err == nil {
			t.Fatalf("unscrubbed change accepted: %+v", cp.Changes[0])
		}
	}

	// Overflow: breakdown buckets wrapping to the headline.
	over := d
	over.ByClass = []BreakdownDelta{
		{Key: "read", BaselinePlanned: math.MaxInt64, BaselineExecuted: math.MaxInt64, CurrentPlanned: 4, CurrentExecuted: 1, CurrentUntested: 3},
		{Key: "write", BaselinePlanned: math.MaxInt64, BaselineExecuted: math.MaxInt64},
		{Key: "delete", BaselinePlanned: 6, BaselineExecuted: 6},
	}
	// MaxInt64+MaxInt64+6 wraps to 4 = baseline planned.
	raw, _ = json.Marshal(over)
	if _, err := ParseDiff(raw); err == nil {
		t.Fatal("overflowing breakdown counts accepted")
	}
}
