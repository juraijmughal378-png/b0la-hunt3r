package mlrank

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// Lane V (2026-12-25): ranking output must never wear
// oracle verdict words, undefined metrics must not read
// as perfect/zero, and provenance must not be forgeable
// through the CSV.

func TestLaneVPredictionsetIsOrderOnly(t *testing.T) {
	for _, set := range [][]string{
		PredictionSet(0.99, 0.5),
		PredictionSet(0.01, 0.5),
		PredictionSet(0.5, 0.5),
		PredictionSet(2, 0.5),
		PredictionSet(-1, 0.5),
		PredictionSet(math.NaN(), 0.5),
		PredictionSet(0.99, math.NaN()),
	} {
		for _, v := range set {
			if v == "confirmed" || v == "not_confirmed" {
				t.Fatalf("ranking set carries verdict word %q", v)
			}
		}
		if len(set) == 0 {
			t.Fatal("empty prediction set")
		}
	}
	if got := PredictionSet(0.99, 0.5); len(got) != 1 || got[0] != RankFirst {
		t.Fatalf("high score set = %v, want [%s]", got, RankFirst)
	}
	// Out-of-range / NaN inputs are ambiguous, never a
	// singleton that could be read as a verdict.
	for _, set := range [][]string{
		PredictionSet(2, 0.5), PredictionSet(math.NaN(), 0.5),
		PredictionSet(0.99, math.NaN()), PredictionSet(0.99, 2),
	} {
		if len(set) != 2 {
			t.Fatalf("invalid input set = %v, want both (ambiguous)", set)
		}
	}
}

func TestLaneVConformalInvalidInputsAmbiguous(t *testing.T) {
	// Invalid calibration data must yield the maximally
	// ambiguous threshold, not an anti-conservative one.
	for name, q := range map[string]float64{
		"alpha NaN":  ConformalThreshold([]float64{0.9, 0.1}, []int{1, 0}, math.NaN()),
		"mismatch":   ConformalThreshold([]float64{0.9}, []int{1, 0}, 0.1),
		"label 2":    ConformalThreshold([]float64{0.9, 0.1}, []int{2, 0}, 0.1),
		"score >1":   ConformalThreshold([]float64{1.5, 0.1}, []int{1, 0}, 0.1),
		"score NaN":  ConformalThreshold([]float64{math.NaN(), 0.1}, []int{1, 0}, 0.1),
		"empty":      ConformalThreshold(nil, nil, 0.1),
		"alpha zero": ConformalThreshold([]float64{0.9}, []int{1}, 0),
	} {
		if q != 1 {
			t.Errorf("%s: qhat=%v, want 1 (ambiguous)", name, q)
		}
	}
	if !math.IsNaN(Coverage(nil, nil, 0.5)) {
		t.Error("empty coverage must be NaN (undefined), not 0")
	}
	if !math.IsNaN(Coverage([]float64{0.9}, []int{1, 0}, 0.5)) {
		t.Error("mismatched coverage must be NaN")
	}
	if !math.IsNaN(Coverage([]float64{0.9}, []int{1}, math.NaN())) {
		t.Error("NaN qhat coverage must be NaN")
	}
}

func TestLaneVUndefinedMetricsAreNaN(t *testing.T) {
	cases := map[string]float64{
		"AUC single class":  AUC([]float64{0.9, 0.8}, []int{1, 1}),
		"AUC mismatch":      AUC([]float64{0.9, 0.8}, []int{1}),
		"AUC NaN score":     AUC([]float64{math.NaN(), 0.1}, []int{1, 0}),
		"AUC label 2":       AUC([]float64{0.9, 0.1}, []int{2, 0}),
		"Brier empty":       BrierScore(nil, nil),
		"Brier mismatch":    BrierScore([]float64{0.9}, []int{1, 0}),
		"Brier score >1":    BrierScore([]float64{2}, []int{0}),
		"ECE empty":         ECE(nil, nil),
		"ECE NaN score":     ECE([]float64{math.NaN()}, []int{1}),
		"ECE label 2":       ECE([]float64{0.5}, []int{2}),
		"NDCG no positives": NDCGAtK([]Ranked{{Row: Row{Label: LabelDefended}, Score: 0.9}}, 1),
		"NDCG k=0":          NDCGAtK([]Ranked{{Row: Row{Label: LabelConfirmed}, Score: 0.9}}, 0),
		"Precision k=0":     PrecisionAtK([]Ranked{{Row: Row{Label: LabelConfirmed}, Score: 0.9}}, 0),
		"Precision empty":   PrecisionAtK(nil, 5),
		"Precision unlabelled": PrecisionAtK(
			[]Ranked{{Row: Row{Label: LabelUnlabelled}, Score: 0.9}}, 1),
		"NDCG unlabelled": NDCGAtK(
			[]Ranked{{Row: Row{Label: LabelUnlabelled}, Score: 0.9}}, 1),
	}
	for name, got := range cases {
		if !math.IsNaN(got) {
			t.Errorf("%s = %v, want NaN (undefined, not a claimable number)", name, got)
		}
	}
	for _, psi := range [][]float64{
		DriftPSI(nil, nil),
		DriftPSI(Generate(1, 10), nil),
		DriftPSI([]Row{{Features: []float64{1}}}, Generate(1, 10)),
	} {
		for i, v := range psi {
			if !math.IsNaN(v) {
				t.Fatalf("DriftPSI invalid [%d]=%v, want NaN not 0 (no-drift)", i, v)
			}
		}
	}
	if got := MeanTestsToFirstKConfirmed(
		[]Ranked{{Row: Row{Label: LabelConfirmed}}}, 0); got != -1 {
		t.Errorf("MeanTests k=0 = %v, want -1", got)
	}
}

func laneVWeights(t *testing.T, trees string) []byte {
	t.Helper()
	feats, err := json.Marshal(FeatureNames)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"format":"bola-rank-weights/v1","features":` +
		string(feats) + `,"trees":` + trees + `}`)
}

func TestLaneVLoadModelRejectsMalformedTrees(t *testing.T) {
	for name, trees := range map[string]string{
		"split feature out of range": `[{"split_feature":999,"threshold":0.5,"decision_type":"<=","left_child":{"leaf_value":-1},"right_child":{"leaf_value":1}}]`,
		"split feature negative":     `[{"split_feature":-1,"threshold":0.5,"decision_type":"<=","left_child":{"leaf_value":-1},"right_child":{"leaf_value":1}}]`,
		"missing child":              `[{"split_feature":0,"threshold":0.5,"decision_type":"<=","left_child":{"leaf_value":-1}}]`,
		"leaf and split":             `[{"leaf_value":1,"split_feature":0,"threshold":0.5,"decision_type":"<=","left_child":{"leaf_value":-1},"right_child":{"leaf_value":1}}]`,
		"bogus decision type":        `[{"split_feature":0,"threshold":0.5,"decision_type":"==","left_child":{"leaf_value":-1},"right_child":{"leaf_value":1}}]`,
		"empty node":                 `[{}]`,
		"leaf overflow magnitude":    `[{"leaf_value":1e308},{"leaf_value":1e308},{"leaf_value":-1e308},{"leaf_value":-1e308},{"leaf_value":-1e308}]`,
	} {
		if _, err := LoadModel(laneVWeights(t, trees)); err == nil {
			t.Errorf("%s: LoadModel accepted malformed weights", name)
		}
	}
}

func TestLaneVScoreRejectsNonFiniteFeatures(t *testing.T) {
	m, err := LoadModel(fixtureWeights(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		feats := make([]float64, len(FeatureNames))
		feats[15] = bad
		if _, err := m.Score(feats); err == nil {
			t.Errorf("Score(feature=%v) accepted", bad)
		}
		if _, err := m.Rank([]Row{{Features: feats, Label: LabelUnlabelled}}); err == nil {
			t.Errorf("Rank(feature=%v) accepted", bad)
		}
	}
}

func TestLaneVExtractIsUnlabelledNotDefended(t *testing.T) {
	rows, err := Extract([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "http://lab/api/users/1", Status: 200,
			ResponseBody: `{"id":1,"email":"a@lab"}`},
		{IdentityLabel: "bob", Method: "GET",
			URL: "http://lab/api/users/1", Status: 200,
			ResponseBody: `{"id":1,"email":"a@lab"}`},
	}, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if rows[0].Label != LabelUnlabelled {
		t.Fatalf("extract label=%q, want unlabelled (no oracle ran)", rows[0].Label)
	}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, rows); err != nil {
		t.Fatal(err)
	}
	// label_binary must be empty, never 0-as-defended.
	if !strings.Contains(buf.String(), ",unlabelled,,export") {
		t.Fatalf("CSV must carry unlabelled with empty binary:\n%s", buf.String())
	}
	s := Summarise(rows)
	if s.ByLabel[LabelUnlabelled] != 1 || s.BySource["export"] != 1 ||
		s.Positives != 0 {
		t.Fatalf("summary = %+v", s)
	}
	// Synthetic provenance is visible in the summary too.
	s = Summarise(Generate(3, 100))
	if s.BySource["synthetic"] != 100 {
		t.Fatalf("synthetic source not summarised: %+v", s)
	}
}

func TestLaneVRowValidateProvenanceAndRanges(t *testing.T) {
	base := Generate(1, 1)[0]
	for name, mutate := range map[string]func(*Row){
		"source CSV injection": func(r *Row) {
			r.Source = "x\n0,0,confirmed,1,synthetic"
		},
		"source comma":  func(r *Row) { r.Source = "synthetic,confirmed" },
		"source empty":  func(r *Row) { r.Source = "" },
		"source quote":  func(r *Row) { r.Source = `"synthetic"` },
		"binary flag 2": func(r *Row) { r.Features[0] = 2 },
		"id_type 99":    func(r *Row) { r.Features[2] = 99 },
		"overlap >1":    func(r *Row) { r.Features[15] = 1.5 },
		"ratio negative": func(r *Row) {
			r.Features[13] = -0.5
		},
		"count negative":   func(r *Row) { r.Features[20] = -1 },
		"count fractional": func(r *Row) { r.Features[20] = 1.5 },
		"depth fractional": func(r *Row) { r.Features[3] = 2.5 },
		"signal huge":      func(r *Row) { r.Features[21] = 1e308 },
		"label bogus":      func(r *Row) { r.Label = "confirmed-finding" },
	} {
		r := base
		r.Features = append([]float64{}, base.Features...)
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: Validate accepted", name)
		}
		var buf bytes.Buffer
		if err := WriteCSV(&buf, []Row{r}); err == nil {
			t.Errorf("%s: WriteCSV accepted", name)
		}
	}
}

func TestLaneVGenerateNegativeAndExtractCollisions(t *testing.T) {
	if len(Generate(1, -1)) != 0 || len(GenerateV2(1, -5)) != 0 {
		t.Fatal("negative n must yield no rows, not panic")
	}
	ex := []Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "http://lab/api/users/1", Status: 200, ResponseBody: `{}`}}
	if _, err := Extract(ex, "alice", "alice"); err == nil {
		t.Error("owner == other accepted")
	}
	if _, err := Extract(ex, "anon", "bob"); err == nil {
		t.Error("owner == anon accepted")
	}
	if _, err := Extract(ex, "alice", ""); err == nil {
		t.Error("empty other accepted")
	}
}

func TestLaneVParseExportStrictness(t *testing.T) {
	for name, data := range map[string]string{
		"null":     `null`,
		"trailing": `[] []`,
		"duplicate identity key": `[{"identity_label":"alice","identity_label":"bob",` +
			`"method":"GET","url":"http://lab/a/1","status":200,"response_body":"{}"}]`,
	} {
		if _, err := ParseExport([]byte(data)); err == nil {
			t.Errorf("%s: ParseExport accepted", name)
		}
	}
	// Real exports carry extra fields (request_body): kept working.
	if _, err := ParseExport([]byte(
		`[{"identity_label":"alice","method":"GET","url":"http://lab/a/1",` +
			`"status":200,"request_body":"","response_body":"{}"}]`)); err != nil {
		t.Errorf("export with request_body rejected: %v", err)
	}
}
