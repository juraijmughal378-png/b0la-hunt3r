package mlrank

import (
	"strings"
	"testing"
)

// Lane Q 2026-12-30 wave2 probes.
//
// Duplicate-view refusal scope: the 2026-12-29d check
// only compared a repeat against the FIRST view kept
// for the role and only on exact raw URL, so a
// conflicting pair for a second object (or the same
// object spelled with a trailing slash / different
// query) was silently ignored and ranking used
// whichever copy arrived first.
func TestLaneQDuplicateViewRefusalScope20261230(t *testing.T) {
	owner := Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://lab.test/api/users/42", Status: 200,
		ResponseBody: `{"id":42,"email":"a@lab.test"}`}
	other43 := Exchange{IdentityLabel: "bob", Method: "GET",
		URL: "https://lab.test/api/users/43", Status: 403,
		ResponseBody: `{"error":"forbidden"}`}
	other42 := Exchange{IdentityLabel: "bob", Method: "GET",
		URL: "https://lab.test/api/users/42", Status: 403,
		ResponseBody: `{"error":"forbidden"}`}
	conflict42 := other42
	conflict42.URL = "https://lab.test/api/users/42/"
	conflict42.Status = 200
	conflict42.ResponseBody = `{"id":42,"email":"a@lab.test"}`
	if _, err := Extract(
		[]Exchange{owner, other43, other42, conflict42},
		"alice", "bob"); err == nil {
		t.Error("conflicting duplicate for second object accepted; first copy silently wins")
	}
	// Same path, query respelling only.
	q1 := other42
	q1.URL = "https://lab.test/api/users/42?view=full"
	q2 := conflict42
	q2.URL = "https://lab.test/api/users/42?view=summary"
	if _, err := Extract([]Exchange{owner, q1, q2},
		"alice", "bob"); err == nil {
		t.Error("conflicting duplicate with different query accepted")
	}
	// Controls: different objects, and an identical
	// re-emission of the second object, still extract.
	same42 := other42
	same42.URL = "https://lab.test/api/users/42/"
	rows, err := Extract(
		[]Exchange{owner, other43, other42, same42},
		"alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Errorf("identical/different-object duplicates: rows=%d err=%v, want 1 row",
			len(rows), err)
	}
}

// Ratio recount: an empty owner body with a non-empty
// other/anon body is an unbounded length ratio, capped
// at the schema max 2 — it encoded 0, the same value
// as "other got nothing", pushing such candidates
// down the ranking order.
func TestLaneQEmptyOwnerLengthRatio20261230(t *testing.T) {
	rows, err := Extract([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: ""},
		{IdentityLabel: "bob", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: `{"id":42,"email":"a@lab.test"}`},
		{IdentityLabel: "anon", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Fatalf("extract: rows=%d err=%v", len(rows), err)
	}
	idx := map[string]int{}
	for i, n := range FeatureNames {
		idx[n] = i
	}
	if got := rows[0].Features[idx["length_ratio_other"]]; got != 2 {
		t.Errorf("length_ratio_other=%v, want cap 2 (empty owner, non-empty other)", got)
	}
	if got := rows[0].Features[idx["length_ratio_anon"]]; got != 2 {
		t.Errorf("length_ratio_anon=%v, want cap 2", got)
	}
	// Controls: both empty stays 0; a plain half ratio
	// still recounts exactly.
	rows, err = Extract([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: "12345678"},
		{IdentityLabel: "bob", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: "1234"},
		{IdentityLabel: "anon", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 403,
			ResponseBody: ""},
	}, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Fatalf("control extract: rows=%d err=%v", len(rows), err)
	}
	if got := rows[0].Features[idx["length_ratio_other"]]; got != 0.5 {
		t.Errorf("control length_ratio_other=%v, want 0.5", got)
	}
	if got := rows[0].Features[idx["length_ratio_anon"]]; got != 0 {
		t.Errorf("control length_ratio_anon=%v, want 0", got)
	}
}

// Secret labels: validSource's credential-prefix list
// was a subset of secretSegment's, so provenance
// tokens shaped like Slack/generic secrets validated
// and rode into CSV/Summarise verbatim; and AWS/JWT/
// sk- segments in a non-final path position leaked
// into the printed candidate template.
func TestLaneQSecretLabels20261230(t *testing.T) {
	base := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelDefended, Source: "export"}
	for _, src := range []string{
		"xoxb-plantedsecret", "xoxp-plantedsecret",
		"token-plantedsecret", "secret-plantedsecret",
		"password-plantedsecret", "sk-plantedsecret",
		"export-xoxb-plantedsecret",
	} {
		r := base
		r.Source = src
		if err := r.Validate(); err == nil ||
			strings.Contains(err.Error(), src) {
			t.Errorf("source %q: Validate err=%v, want refusal without echo", src, err)
		}
		if strings.Contains(r.CSV(), src) {
			t.Errorf("source %q leaks into CSV", src)
		}
		for s := range Summarise([]Row{r}).BySource {
			if strings.Contains(s, src) {
				t.Errorf("source %q leaks into Summarise", src)
			}
		}
	}
	for _, seg := range []string{
		"AKIAIOSFODNN7EXAMPLE", "sk-proj-plantedsecret",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
	} {
		cands, err := ExtractCandidates([]Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL:    "https://lab.test/api/" + seg + "/users/42",
				Status: 200, ResponseBody: `{"id":42}`},
		}, "alice", "bob")
		if err != nil || len(cands) != 1 {
			t.Fatalf("segment %q: cands=%d err=%v", seg, len(cands), err)
		}
		if strings.Contains(strings.ToLower(cands[0].Template),
			strings.ToLower(seg)) {
			t.Errorf("template leaks secret segment: %q", cands[0].Template)
		}
	}
	// Controls: ordinary provenance and template pass.
	if err := base.Validate(); err != nil {
		t.Errorf("control source refused: %v", err)
	}
	if !strings.HasSuffix(base.CSV(), ",defended,0,export") {
		t.Errorf("control CSV changed: %q", base.CSV())
	}
	cands, err := ExtractCandidates([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL:    "https://lab.test/api/users/42",
			Status: 200, ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(cands) != 1 ||
		cands[0].Template != "/api/users/{id}" {
		t.Errorf("control candidate: %+v err=%v", cands, err)
	}
}
