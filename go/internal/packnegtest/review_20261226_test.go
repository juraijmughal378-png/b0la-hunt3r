package packnegtest

import (
	"strings"
	"testing"
)

// Review 2026-12-26: conversion honesty.
//
// 1. normalizeRule delegated to proofcontract.NormalizeRuleName
//    alone, with no punctuation fold: bolataxonomy and negtest
//    refuse "shared/baseline" / "access+refused" (wave4 lane
//    U), but a pack carrying the same disguised downgrade
//    rule converted here — and the trial negtest.Generate
//    could not catch it, because the converted finding does
//    not carry the rule. The adapter was the weakest surface
//    for the exact signal it exists to gate.
// 2. Convert's duplicate key covered only method/template/
//    object/identities, while negtest's case identity also
//    covers the request body (lane G: two GraphQL
//    operations on POST /graphql differ only in body).
//    Distinct proven findings were skipped as duplicates —
//    regression cases silently missing from the suite while
//    the skip reason claimed a duplicate. Status/canary
//    variants of one hole stay duplicates (wave13C).
// 3. A reproduction exchange answering a different status
//    than the accessed exchange still converted on the
//    counters' claim: the second run did not reproduce the
//    accessed outcome, whatever Runs/SecondRunConfirmed say.

func TestReview20261226PunctuationDisguisedRuleSkipped(t *testing.T) {
	for _, rule := range []string{
		"shared/baseline", "shared+baseline", "shared—baseline",
		"(shared_baseline)", "access/refused", "access+refused",
		"function—refused", "access_refuse\u0301d", "ⓐccess/refused",
	} {
		in := confirmed()
		in.Rule = rule
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("rule %q: findings=%d skipped=%+v, want 0/1",
				rule, len(res.Findings), res.Skipped)
		}
	}
	// Same disguise arriving through a pack.
	p := confirmedPack()
	p.Contract.Oracle.Rule = "shared/baseline"
	res := Convert([]PackFinding{FromPack(p)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "shared-downgraded") {
		t.Fatalf("pack shared/baseline: findings=%d skipped=%+v",
			len(res.Findings), res.Skipped)
	}
	// Positive controls: confirming and free-text rules convert.
	for _, rule := range []string{"canary_marker_match", "operator prose", ""} {
		in := confirmed()
		in.Rule = rule
		if res := Convert([]PackFinding{in}); len(res.Findings) != 1 {
			t.Errorf("rule %q: findings=%d skipped=%+v, want 1/0",
				rule, len(res.Findings), res.Skipped)
		}
	}
}

func TestReview20261226DistinctCasesNotDuplicates(t *testing.T) {
	graphql := func(body string) PackFinding {
		in := confirmed()
		in.Method = "POST"
		in.URL = "https://lab.example.com/graphql"
		in.RequestBody = body
		in.ContentType = "application/json"
		return in
	}
	res := Convert([]PackFinding{
		graphql(`{"query":"{ document(id: 42) }"}`),
		graphql(`{"query":"{ invoice(id: 42) }"}`),
	})
	if len(res.Findings) != 2 || len(res.Skipped) != 0 {
		t.Fatalf("distinct GraphQL bodies: findings=%d skipped=%+v, want 2/0",
			len(res.Findings), res.Skipped)
	}
	// Status-set and canary-env variants are operator
	// expectations for the same hole: one deterministic
	// kept copy, the rest duplicate skips (wave13C pin).
	a := confirmed()
	b := confirmed()
	b.EnforcedStatuses = []int{404}
	c := confirmed()
	c.CanaryEnv = "ORDER_CANARY_ALT"
	res = Convert([]PackFinding{a, b, c})
	if len(res.Findings) != 1 || len(res.Skipped) != 2 {
		t.Fatalf("status/canary variants: findings=%d skipped=%+v, want 1/2",
			len(res.Findings), res.Skipped)
	}
	// An exact re-supply is still a duplicate skip.
	res = Convert([]PackFinding{confirmed(), confirmed()})
	if len(res.Findings) != 1 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "duplicate") {
		t.Fatalf("exact duplicate: findings=%d skipped=%+v, want 1/1 duplicate",
			len(res.Findings), res.Skipped)
	}
}

func TestReview20261226ReproductionStatusMismatchSkipped(t *testing.T) {
	p := confirmedPack()
	p.Contract.Exchanges[2].Status = 403
	res := Convert([]PackFinding{FromPack(p)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "reproduction") {
		t.Fatalf("reproduction 403 vs accessed 200: findings=%d skipped=%+v",
			len(res.Findings), res.Skipped)
	}
	// Positive control: matching statuses convert.
	res = Convert([]PackFinding{FromPack(confirmedPack())})
	if len(res.Findings) != 1 || len(res.Skipped) != 0 {
		t.Fatalf("matching reproduction: findings=%d skipped=%+v, want 1/0",
			len(res.Findings), res.Skipped)
	}
}
