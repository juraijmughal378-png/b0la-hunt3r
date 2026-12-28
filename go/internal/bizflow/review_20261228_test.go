package bizflow

import (
	"strings"
	"testing"
)

// Review 2026-12-28 wave E: Detail must not assert a
// verdict whose own evidence fields are absent, and a
// repeated-use entry tied across identities must not
// claim the hits came from one identity.
func TestReview20261228DetailEvidenceGuards(t *testing.T) {
	base := Entry{Flow: "checkout", Template: "/checkout", Method: "POST",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	unsupported := []Entry{}
	e := base
	e.Verdict = VerdictClientPriced // no Field
	unsupported = append(unsupported, e)
	e = base
	e.Verdict, e.Field, e.Shape = VerdictNegativeQty, "qty", "sideways"
	unsupported = append(unsupported, e)
	e = base
	e.Verdict = VerdictStepSkip // no Step
	unsupported = append(unsupported, e)
	e = base
	e.Verdict, e.Hits = VerdictRepeatedUse, RepeatedThreshold // no RetryShape
	unsupported = append(unsupported, e)
	e = base
	e.Verdict, e.Hits, e.RetryShape = VerdictRepeatedUse, RepeatedThreshold, "identical"
	e.Identities = nil
	unsupported = append(unsupported, e)
	for _, u := range unsupported {
		if d := u.Detail(); !strings.Contains(d, "inventoried quiet") {
			t.Errorf("unsupported %s Detail asserted verdict: %q", u.Verdict, d)
		}
	}
	// Positive controls: supported verdicts keep their claim.
	e = base
	e.Verdict, e.Field = VerdictClientPriced, "price"
	if !strings.Contains(e.Detail(), "price key") {
		t.Errorf("supported client-priced Detail changed: %q", e.Detail())
	}
	e = base
	e.Verdict, e.Hits, e.RetryShape = VerdictRepeatedUse, RepeatedThreshold, "varied"
	e.Identities = []string{"alice", "bob"}
	d := e.Detail()
	if strings.Contains(d, "by one identity") {
		t.Errorf("tied repeated-use Detail claims one identity: %q", d)
	}
	if !strings.Contains(d, "alice, bob") {
		t.Errorf("repeated-use Detail lost identities: %q", d)
	}
}
