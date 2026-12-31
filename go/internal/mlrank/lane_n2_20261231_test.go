package mlrank

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// Lane N continuation 2026-12-31 (wave 4 overall).
//
// Score saturation: Score documents a priority in
// (0,1), but a valid leaf of 100 made the sigmoid
// exactly 1.0 in float64 (and -1000 exactly 0.0) —
// a ranking priority reading as certainty/clearance,
// which ML must never emit. Order only.
func TestLaneN2ScoreNeverSaturates20261231(t *testing.T) {
	feats := fmt.Sprintf("%q", FeatureNames)
	feats = strings.ReplaceAll(feats, " ", ",")
	for _, leaf := range []string{"100", "-1000", "10000", "-10000"} {
		model, err := LoadModel([]byte(
			`{"format":"bola-rank-weights/v1","features":` + feats +
				`,"trees":[{"leaf_value":` + leaf + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		s, err := model.Score(make([]float64, len(FeatureNames)))
		if err != nil {
			t.Fatal(err)
		}
		if s <= 0 || s >= 1 {
			t.Errorf("leaf %s: score=%v, want strictly inside (0,1)", leaf, s)
		}
	}
	// Control: an ordinary leaf keeps its sigmoid.
	model, err := LoadModel([]byte(
		`{"format":"bola-rank-weights/v1","features":` + feats +
			`,"trees":[{"leaf_value":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := model.Score(make([]float64, len(FeatureNames))); s < 0.87 || s > 0.89 {
		t.Errorf("control score=%v, want ~0.881", s)
	}
}

// DriftPSI honesty: a finite but out-of-schema feature
// (method_write=999) was binned like real data, so a
// malformed comparison could quote a PSI figure.
// Invalid rows are unknown drift (NaN), as non-finite
// rows already were.
func TestLaneN2DriftPSIOutOfSchema20261231(t *testing.T) {
	mk := func(v float64) []Row {
		rows := make([]Row, 20)
		for i := range rows {
			rows[i] = Row{Features: make([]float64, len(FeatureNames)),
				Label: LabelDefended, Source: "export"}
			rows[i].Features[0] = v
		}
		return rows
	}
	for i, psi := range DriftPSI(mk(0), mk(999)) {
		if !math.IsNaN(psi) {
			t.Errorf("out-of-schema DriftPSI[%d]=%v, want NaN", i, psi)
		}
	}
	// Control: identical in-schema rows still read 0.
	for i, psi := range DriftPSI(mk(0), mk(0)) {
		if psi != 0 {
			t.Errorf("control DriftPSI[%d]=%v, want 0", i, psi)
		}
	}
}

// Secret labels, disguised spellings: secretSegment
// matched only the plain ASCII spelling, so a
// full-width, homoglyph or double-percent-encoded
// token segment rode into the printed candidate
// template (decodable / visually identical).
func TestLaneN2SecretTemplateDisguised20261231(t *testing.T) {
	for _, seg := range []string{
		"ｇｈｐ_plantedsecret",     // full-width ghp_
		"ghр_plantedsecret",     // Cyrillic р for p
		"%2567hp_plantedsecret", // double-encoded g
		"%67hp_plantedsecret",   // single-encoded g
		"ｓｋ-plantedsecret",      // full-width sk-
	} {
		cands, err := ExtractCandidates([]Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL:    "https://lab.test/api/" + seg + "/users/42",
				Status: 200, ResponseBody: `{"id":42}`},
		}, "alice", "bob")
		if err != nil || len(cands) != 1 {
			t.Fatalf("segment %q: cands=%d err=%v", seg, len(cands), err)
		}
		if strings.Contains(cands[0].Template, "plantedsecret") {
			t.Errorf("template leaks disguised secret segment %q: %q",
				seg, cands[0].Template)
		}
	}
	// Control: ordinary segments still print.
	cands, err := ExtractCandidates([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL:    "https://lab.test/api/ghost-users/task-force/42",
			Status: 200, ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(cands) != 1 ||
		!strings.Contains(cands[0].Template, "ghost-users") {
		t.Errorf("control candidate changed: %+v err=%v", cands, err)
	}
}

// Wave 2: Score accepted finite out-of-schema
// features (method_write=999, length_ratio=1e6) and
// returned a plausible priority from a row Validate
// refuses — ranking on impossible input.
func TestLaneN2ScoreOutOfSchemaFeature20261231(t *testing.T) {
	feats := fmt.Sprintf("%q", FeatureNames)
	feats = strings.ReplaceAll(feats, " ", ",")
	model, err := LoadModel([]byte(
		`{"format":"bola-rank-weights/v1","features":` + feats +
			`,"trees":[{"leaf_value":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for idx, bad := range map[int]float64{0: 999, 13: 1e6, 2: 99, 3: -1} {
		f := make([]float64, len(FeatureNames))
		f[idx] = bad
		if _, err := model.Score(f); err == nil {
			t.Errorf("Score(feature %s=%v) accepted", FeatureNames[idx], bad)
		}
	}
	if _, err := model.Score(make([]float64, len(FeatureNames))); err != nil {
		t.Errorf("control Score refused: %v", err)
	}
}

// Wave 3 conformal/ranking honesty: PrecisionAtK and
// NDCGAtK trusted the caller's order, so a hand-built
// unsorted "ranked" list (confirmed row first with
// the lowest score) quoted perfect top-k quality the
// scores themselves refute. Unsorted is undefined.
func TestLaneN2RankedMetricsRequireSortedOrder20261231(t *testing.T) {
	mk := func(label Label, score float64) Ranked {
		return Ranked{Row: Row{Features: make([]float64, len(FeatureNames)),
			Label: label, Source: "export"}, Score: score}
	}
	unsorted := []Ranked{mk(LabelConfirmed, 0.1), mk(LabelDefended, 0.9)}
	if got := PrecisionAtK(unsorted, 1); !math.IsNaN(got) {
		t.Errorf("PrecisionAtK(unsorted)=%v, want NaN", got)
	}
	if got := NDCGAtK(unsorted, 2); !math.IsNaN(got) {
		t.Errorf("NDCGAtK(unsorted)=%v, want NaN", got)
	}
	sorted := []Ranked{mk(LabelDefended, 0.9), mk(LabelConfirmed, 0.1)}
	if got := PrecisionAtK(sorted, 2); got != 0.5 {
		t.Errorf("control PrecisionAtK=%v, want 0.5", got)
	}
	if got := NDCGAtK(sorted, 2); math.IsNaN(got) || got <= 0 || got >= 1 {
		t.Errorf("control NDCGAtK=%v, want in (0,1)", got)
	}
	// Equal scores are a legitimate tie order.
	tied := []Ranked{mk(LabelConfirmed, 0.5), mk(LabelDefended, 0.5)}
	if got := PrecisionAtK(tied, 1); got != 1 {
		t.Errorf("tied PrecisionAtK=%v, want 1", got)
	}
}
