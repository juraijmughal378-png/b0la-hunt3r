package mlrank

import (
	"fmt"
	"strings"
	"testing"
)

// Lane N 2026-12-31 wave3.
//
// Conformal small-sample honesty: with fewer than
// 1/alpha - 1 calibration samples the threshold must
// stay maximally ambiguous (both order labels), never
// a clamped quantile quoting coverage the maths
// cannot give; at exactly enough samples it may
// tighten. Repeated discrete scores are legitimate
// independent calibration rows and still count.
func TestLaneNConformalSmallSample20261231(t *testing.T) {
	scores := []float64{0.99, 0.98, 0.97, 0.96, 0.95, 0.94, 0.93, 0.92}
	labels := []int{1, 1, 1, 1, 1, 1, 1, 1}
	if q := ConformalThreshold(scores, labels, 0.1); q != 1 {
		t.Errorf("8 calibration samples at alpha=0.1: qhat=%v, want 1", q)
	}
	if set := PredictionSet(0.99, 1); len(set) != 2 {
		t.Errorf("small-sample set=%v, want both order labels", set)
	}
	scores = append(scores, 0.91)
	labels = append(labels, 1)
	q := ConformalThreshold(scores, labels, 0.1)
	if q >= 1 || q <= 0 {
		t.Errorf("9 calibration samples at alpha=0.1: qhat=%v, want in (0,1)", q)
	}
	// Discrete repeated scores from independent rows
	// are real calibration mass, not duplicate lines
	// to discard: 100 rows at two score values still
	// fit a threshold.
	big := make([]float64, 100)
	bigLabels := make([]int, 100)
	for i := range big {
		if i%2 == 0 {
			big[i], bigLabels[i] = 0.99, 1
		} else {
			big[i], bigLabels[i] = 0.01, 0
		}
	}
	if q := ConformalThreshold(big, bigLabels, 0.1); q >= 1 {
		t.Errorf("discrete calibration qhat=%v, want < 1", q)
	}
}

// CSV schema width / feature range: a hand-built row
// with the wrong feature count printed that many
// columns (label/source shifted into feature columns
// under the header), and finite out-of-schema values
// printed verbatim. Both must fail loudly in place.
func TestLaneNCSVSchemaWidthAndRange20261231(t *testing.T) {
	short := Row{Features: []float64{1, 0},
		Label: LabelConfirmed, Source: "export"}
	line := short.CSV()
	if parts := strings.Split(line, ","); len(parts) != len(FeatureNames)+3 {
		t.Errorf("short row CSV columns=%d, want %d: %q",
			len(parts), len(FeatureNames)+3, line)
	}
	if !strings.HasSuffix(line, ",confirmed,1,export") {
		t.Errorf("short row CSV suffix shifted: %q", line)
	}
	long := Row{Features: append(make([]float64, len(FeatureNames)), 7, 8),
		Label: LabelDefended, Source: "export"}
	if parts := strings.Split(long.CSV(), ","); len(parts) != len(FeatureNames)+3 {
		t.Errorf("long row CSV columns=%d, want %d",
			len(parts), len(FeatureNames)+3)
	}
	bad := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelDefended, Source: "export"}
	bad.Features[0] = 999    // method_write is binary
	bad.Features[13] = 1e308 // length_ratio_other caps at 2
	line = bad.CSV()
	if strings.Contains(line, "999") || strings.Contains(line, "1e+308") {
		t.Errorf("out-of-schema feature printed verbatim: %q", line)
	}
	if n := strings.Count(line, "{invalid-feature}"); n != 2 {
		t.Errorf("invalid-feature markers=%d, want 2: %q", n, line)
	}
	// Control: an in-schema row renders unchanged.
	ok := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelConfirmed, Source: "synthetic"}
	ok.Features[0] = 1
	ok.Features[13] = 0.5
	if line := ok.CSV(); !strings.HasPrefix(line, "1,0,0,") ||
		!strings.Contains(line, ",0.5,") ||
		!strings.HasSuffix(line, ",confirmed,1,synthetic") {
		t.Errorf("control CSV changed: %q", line)
	}
}

// Secret-shaped labels: secretSegment missed GitHub
// OAuth (gho_/ghu_/ghs_/ghr_), Slack app/config
// (xoxa-/xoxr-/xoxs-/xapp-), Google API (AIza...) and
// Google OAuth (ya29....) shapes, so they validated as
// provenance and leaked verbatim into candidate
// templates from non-final path segments.
func TestLaneNSecretLabelShapes20261231(t *testing.T) {
	base := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelDefended, Source: "export"}
	for _, src := range []string{
		"gho_plantedsecret", "ghu_plantedsecret",
		"ghs_plantedsecret", "ghr_plantedsecret",
		"xoxa-plantedsecret", "xoxr-plantedsecret",
		"xoxs-plantedsecret", "xapp-plantedsecret",
		"export-gho_plantedsecret",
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
	}
	for _, seg := range []string{
		"gho_plantedsecretvalue",
		"AIzaPlantedSecretValue0123456789",
		"ya29.plantedsecretvalue",
		"xoxa-plantedsecretvalue",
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
	// Controls: ordinary words containing the letters
	// stay, and ordinary provenance still validates.
	if err := base.Validate(); err != nil {
		t.Errorf("control source refused: %v", err)
	}
	cands, err := ExtractCandidates([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL:    "https://lab.test/api/ghost-users/task-force/42",
			Status: 200, ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(cands) != 1 ||
		!strings.Contains(cands[0].Template, "ghost-users") {
		t.Errorf("control candidate: %+v err=%v", cands, err)
	}
}

// ML ranks order only, never confirms: Rank must keep
// every row, keep its oracle/truth label exactly, and
// never turn a high score into a confirmed label or a
// low score into a clearance. PredictionSet likewise
// speaks only in order labels.
func TestLaneNRankOrderOnlyNeverConfirms20261231(t *testing.T) {
	feats := fmt.Sprintf("%q", FeatureNames)
	feats = strings.ReplaceAll(feats, " ", ",")
	model, err := LoadModel([]byte(
		`{"format":"bola-rank-weights/v1","features":` + feats +
			`,"trees":[{"leaf_value":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(label Label) Row {
		return Row{Features: make([]float64, len(FeatureNames)),
			Label: label, Source: "export"}
	}
	rows := []Row{mk(LabelUnlabelled), mk(LabelConfirmed), mk(LabelDefended)}
	ranked, err := model.Rank(rows)
	if err != nil || len(ranked) != len(rows) {
		t.Fatalf("rank: n=%d err=%v, want all %d rows kept", len(ranked), err, len(rows))
	}
	for i, r := range ranked {
		if r.Row.Label != rows[i].Label {
			t.Errorf("ranked[%d] label=%q, want unchanged %q (score %v)",
				i, r.Row.Label, rows[i].Label, r.Score)
		}
		if r.Score <= 0 || r.Score >= 1 {
			t.Errorf("ranked[%d] score=%v, want priority in (0,1)", i, r.Score)
		}
	}
	for _, set := range [][]string{
		PredictionSet(1, 0), PredictionSet(0, 0), PredictionSet(0.5, 1),
	} {
		for _, member := range set {
			if member != RankFirst && member != RankDeferred {
				t.Errorf("prediction set member %q is not an order label", member)
			}
		}
	}
}

// Wave 2: Summarise counted a confirmed label as a
// positive even when the row itself was invalid
// (no features, secret provenance), inflating the
// dataset card's positive count with rows WriteCSV
// would refuse to ship.
func TestLaneNSummariseInvalidPositive20261231(t *testing.T) {
	invalid := Row{Label: LabelConfirmed, Source: "ghp_plantedsecret"}
	s := Summarise([]Row{invalid})
	if s.Positives != 0 {
		t.Errorf("invalid confirmed row counted positive: %+v", s)
	}
	valid := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelConfirmed, Source: "synthetic"}
	if s := Summarise([]Row{valid, invalid}); s.Positives != 1 || s.Rows != 2 {
		t.Errorf("control summary wrong: %+v", s)
	}
}

// Wave 3 secret labels: Candidate.Method carried the
// recorded method verbatim (upper-cased), so a token
// or line-forging string in the method field rode
// into ranking output beside the redacted template.
func TestLaneNCandidateMethodSecret20261231(t *testing.T) {
	for _, method := range []string{
		"ghp_plantedsecretvalue", "GET\nforged-line",
	} {
		cands, err := ExtractCandidates([]Exchange{
			{IdentityLabel: "alice", Method: method,
				URL:    "https://lab.test/api/users/42",
				Status: 200, ResponseBody: `{"id":42}`},
		}, "alice", "bob")
		if err != nil || len(cands) != 1 {
			t.Fatalf("method %q: cands=%d err=%v", method, len(cands), err)
		}
		if strings.Contains(strings.ToLower(cands[0].Method), "ghp_") ||
			strings.Contains(cands[0].Method, "\n") {
			t.Errorf("candidate method leaks/forges: %q", cands[0].Method)
		}
	}
	cands, err := ExtractCandidates([]Exchange{
		{IdentityLabel: "alice", Method: "delete",
			URL:    "https://lab.test/api/users/42",
			Status: 200, ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(cands) != 1 || cands[0].Method != "DELETE" {
		t.Errorf("control candidate method changed: %+v err=%v", cands, err)
	}
}
