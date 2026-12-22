package soft200

import (
	"strings"
	"testing"
	"time"
)

// Regression tests for the 2026-12-22 security/correctness
// review. Each test names the finding it pins.

func TestReviewNestedWrapperWalkIsNotExponential(t *testing.T) {
	// A 20-deep {"data":{...}} nest (217 bytes) took ~1.9s
	// before the fix because each level re-walked its
	// payload subtree; depth 40 would have taken hours.
	body := `{"id":1,"note":"private diary entry"}`
	for i := 0; i < 40; i++ {
		body = `{"data":` + body + `}`
	}
	start := time.Now()
	got := JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: `{"id":9,"note":"owner private thing"}`},
		Cross: Response{Status: 200, Body: body},
	})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("nested wrapper judge took %v; shape walk must be linear", elapsed)
	}
	if got.Verdict == Bypassed {
		t.Fatalf("unproven nested body must not bypass: %+v", got)
	}
	// GraphQL errors/data nesting had the same blow-up via
	// double evaluation of the data shape.
	gql := `{"id":1,"note":"private diary entry"}`
	for i := 0; i < 40; i++ {
		gql = `{"errors":[{"message":"x"}],"data":` + gql + `}`
	}
	start = time.Now()
	_ = JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: `{"id":9,"note":"owner private thing"}`},
		Cross: Response{Status: 200, Body: gql},
	})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("nested GraphQL judge took %v; shape walk must be linear", elapsed)
	}
}

func TestReviewFoldedKeyCollisionDeterministic(t *testing.T) {
	// {"data":{...},"Data":null} flipped between enforced
	// and inconclusive across runs because the folded map
	// winner depended on Go map iteration order.
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		got := JudgeEnforcement(Input{
			Owner: Response{Status: 200, Body: `{"id":9,"note":"owner private thing"}`},
			Cross: Response{Status: 200, Body: `{"data":{"id":5,"note":"someone else data"},"Data":null}`},
		})
		seen[string(got.Verdict)+"/"+got.Rule] = true
	}
	if len(seen) != 1 {
		t.Fatalf("verdict nondeterministic for folded-key collision: %v", seen)
	}
}

func TestReviewHugeExponentNoAmplification(t *testing.T) {
	// Many small tokens with huge exponents must not expand
	// into megabytes of canonical digits each.
	ownerNums := strings.Repeat("1e1000000,", 2000)
	crossNums := strings.Repeat("1.0e1000000,", 2000)
	owner := `{"id":1,"vals":[` + strings.TrimSuffix(ownerNums, ",") + `]}`
	cross := `{"id":1,"vals":[` + strings.TrimSuffix(crossNums, ",") + `]}`
	start := time.Now()
	got := JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: owner},
		Cross: Response{Status: 200, Body: cross},
	})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("huge-exponent judge took %v; canonicalisation must be bounded", elapsed)
	}
	if got.Verdict == Bypassed {
		t.Fatalf("distinct huge-exponent spellings must not prove bypass: %+v", got)
	}
	// Ordinary exponent spellings still compare equal.
	got = JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: `{"id":42,"balance":100}`},
		Cross: Response{Status: 200, Body: `{"id":42,"balance":1e2}`},
	})
	if got.Verdict != Bypassed {
		t.Fatalf("1e2 vs 100 must still be identical-body proof: %+v", got)
	}
}

func TestReviewOversizedErrorNullHeadNotEnforced(t *testing.T) {
	// {"error":null,"data":{...huge...}} was enforced
	// soft-200 purely because "error" appeared in the head.
	cross := `{"error":null,"data":{"id":9,"note":"` +
		strings.Repeat("p", MaxParseBytes) + `"}}`
	got := JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: `{"id":9,"note":"owner private thing"}`},
		Cross: Response{Status: 200, Body: cross},
	})
	if got.Verdict == Enforced {
		t.Fatalf("oversized error:null + data body must not be enforced: %+v", got)
	}
}

func TestReviewBatchLaterNeedsOwnFirst(t *testing.T) {
	// Foreign returned behind a foreign first element is
	// not first-element-only evidence.
	got := JudgeBatch([]BatchProbe{
		{Status: 200, Elements: []BatchElement{
			{ID: "f1", Foreign: true, Outcome: OutcomeError},
			{ID: "f2", Foreign: true, Outcome: OutcomeReturned},
			{ID: "o1", Foreign: false, Outcome: OutcomeReturned},
		}},
	})
	if got.Pattern == PatternFirstElementOnly {
		t.Fatalf("foreign-behind-foreign must not be first-element-only: %+v", got)
	}
	if !got.ForeignLeaked {
		t.Fatalf("the observed foreign leak must still be reported: %+v", got)
	}
	// The genuine pattern still classifies.
	got = JudgeBatch([]BatchProbe{
		{Status: 200, Elements: []BatchElement{
			{ID: "o1", Foreign: false, Outcome: OutcomeReturned},
			{ID: "f1", Foreign: true, Outcome: OutcomeReturned},
		}},
		{Status: 403, Elements: []BatchElement{
			{ID: "f1", Foreign: true, Outcome: OutcomeError},
			{ID: "o1", Foreign: false, Outcome: OutcomeOmitted},
		}},
	})
	if got.Pattern != PatternFirstElementOnly {
		t.Fatalf("genuine first-element-only pattern lost: %+v", got)
	}
}
