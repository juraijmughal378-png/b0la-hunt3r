package mlrank

import (
	"math"
	"math/rand"
	"os"
	"testing"
)

func TestGenerateV2DeterministicAndValid(t *testing.T) {
	a := GenerateV2(42, 5000)
	b := GenerateV2(42, 5000)
	pos := 0
	for i, r := range a {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		if r.Label != b[i].Label || r.Features[3] != b[i].Features[3] {
			t.Fatal("not deterministic")
		}
		pos += r.Label.Binary()
		if r.Source != "synthetic-v2" {
			t.Fatal("source")
		}
	}
	rate := float64(pos) / 5000
	if rate < 0.18 || rate > 0.26 {
		t.Fatalf("prevalence %.3f", rate)
	}
}

func TestGenerateV2HardNegativesExist(t *testing.T) {
	rows := GenerateV2(7, 20000)
	idx := map[string]int{}
	for i, n := range FeatureNames {
		idx[n] = i
	}
	sharedPriv, publicAnonRefused, confirmedAnon, defended200 := 0, 0, 0, 0
	for _, r := range rows {
		switch r.Label {
		case LabelShared:
			if r.Features[idx["private_keys_other"]] >= 2 {
				sharedPriv++
			}
		case LabelPublic:
			if r.Features[idx["status_anon_2xx"]] == 0 {
				publicAnonRefused++
			}
		case LabelConfirmed:
			if r.Features[idx["status_anon_2xx"]] == 1 {
				confirmedAnon++
			}
		case LabelDefended:
			if r.Features[idx["status_other_2xx"]] == 1 {
				defended200++
			}
		}
	}
	if sharedPriv == 0 || publicAnonRefused == 0 ||
		confirmedAnon == 0 || defended200 == 0 {
		t.Fatalf("hard cases missing %d %d %d %d",
			sharedPriv, publicAnonRefused, confirmedAnon, defended200)
	}
}

func TestMetricsKnownValues(t *testing.T) {
	scores := []float64{0.9, 0.8, 0.2, 0.1}
	labels := []int{1, 1, 0, 0}
	if AUC(scores, labels) != 1 {
		t.Fatal("auc perfect")
	}
	if AUC([]float64{0.1, 0.9}, []int{1, 0}) != 0 {
		t.Fatal("auc reversed")
	}
	if math.Abs(AUC([]float64{0.5, 0.5}, []int{1, 0})-0.5) > 1e-9 {
		t.Fatal("auc ties")
	}
	if BrierScore(scores, labels) <= 0 || ECE(scores, labels) < 0 {
		t.Fatal("brier/ece")
	}
	ranked := []Ranked{
		{Row: Row{Label: LabelConfirmed}, Score: 0.9},
		{Row: Row{Label: LabelPublic}, Score: 0.8},
		{Row: Row{Label: LabelConfirmed}, Score: 0.7},
	}
	if NDCGAtK(ranked, 3) <= 0.8 || NDCGAtK(ranked, 3) > 1 {
		t.Fatalf("ndcg %f", NDCGAtK(ranked, 3))
	}
}

func TestDriftPSISelfZeroAndShiftHigh(t *testing.T) {
	ref := Generate(1, 4000)
	self := DriftPSI(ref, ref)
	for i, v := range self {
		if v > 0.01 {
			t.Fatalf("self drift %s=%f", FeatureNames[i], v)
		}
	}
	shifted := Generate(2, 4000)
	for i := range shifted {
		shifted[i].Features[3] += 10 // path_depth shift
	}
	psi := DriftPSI(ref, shifted)
	if psi[3] < 0.25 {
		t.Fatalf("shift psi %f", psi[3])
	}
}

// Property: Rank never drops/duplicates rows, scores in
// (0,1), sorted descending — for random weights/rows.
func TestRankProperty(t *testing.T) {
	data, err := os.ReadFile("../../../labs/ml/bola-rank-weights.json")
	if err != nil {
		t.Skip("weights not present")
	}
	m, err := LoadModel(data)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(99))
	for trial := 0; trial < 50; trial++ {
		rows := GenerateV2(rng.Int63(), 200)
		ranked, err := m.Rank(rows)
		if err != nil {
			t.Fatal(err)
		}
		if len(ranked) != len(rows) {
			t.Fatal("dropped rows")
		}
		for i, r := range ranked {
			if r.Score <= 0 || r.Score >= 1 {
				t.Fatalf("score %f", r.Score)
			}
			if i > 0 && ranked[i-1].Score < r.Score {
				t.Fatal("not sorted")
			}
		}
	}
}

func FuzzLoadModel(f *testing.F) {
	f.Add([]byte(`{"format":"bola-rank-weights/v1"}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := LoadModel(data)
		if err == nil && m != nil {
			_, _ = m.Score(make([]float64, len(FeatureNames)))
		}
	})
}

func FuzzRowValidate(f *testing.F) {
	f.Fuzz(func(t *testing.T, a, b float64) {
		r := Row{Features: make([]float64, len(FeatureNames)),
			Label: LabelConfirmed}
		r.Features[0], r.Features[1] = a, b
		err := r.Validate()
		if (math.IsNaN(a) || math.IsInf(a, 0) ||
			math.IsNaN(b) || math.IsInf(b, 0)) && err == nil {
			t.Fatal("non-finite accepted")
		}
	})
}

func BenchmarkRank10k(b *testing.B) {
	data, err := os.ReadFile("../../../labs/ml/bola-rank-weights.json")
	if err != nil {
		b.Skip("weights not present")
	}
	m, err := LoadModel(data)
	if err != nil {
		b.Fatal(err)
	}
	rows := GenerateV2(5, 10000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.Rank(rows); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScore(b *testing.B) {
	data, err := os.ReadFile("../../../labs/ml/bola-rank-weights.json")
	if err != nil {
		b.Skip("weights not present")
	}
	m, _ := LoadModel(data)
	f := GenerateV2(5, 1)[0].Features
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = m.Score(f)
	}
}

func TestExtractAdversarialBodies(t *testing.T) {
	deep := `{"a":`
	for i := 0; i < 500; i++ {
		deep += `{"a":`
	}
	deep += `1`
	for i := 0; i < 501; i++ {
		deep += `}`
	}
	ex := []Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "http://lab/api/users/123", Status: 200,
			ResponseBody: deep},
		{IdentityLabel: "bob", Method: "GET",
			URL: "http://lab/api/users/123", Status: 200,
			ResponseBody: `{"email":"x@lab.local","id":123}`},
	}
	rows, err := Extract(ex, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %d err %v", len(rows), err)
	}
	if err := rows[0].Validate(); err != nil {
		t.Fatal(err)
	}
	// Bad URL error must not echo credentials.
	_, err = Extract([]Exchange{{IdentityLabel: "alice",
		Method: "GET", URL: "http://user:pass@\x7f/api",
		Status: 200}}, "alice", "bob")
	if err != nil && (contains(err.Error(), "pass")) {
		t.Fatalf("credential echoed: %v", err)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) &&
		(func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		})()
}

func FuzzExtract(f *testing.F) {
	f.Add("GET", "/api/users/123", `{"email":"a@b.c"}`, 200)
	f.Fuzz(func(t *testing.T, method, path, body string, status int) {
		ex := []Exchange{
			{IdentityLabel: "alice", Method: method,
				URL: "http://lab" + path, Status: status,
				ResponseBody: body},
			{IdentityLabel: "bob", Method: method,
				URL: "http://lab" + path, Status: status,
				ResponseBody: body},
		}
		rows, err := Extract(ex, "alice", "bob")
		if err != nil {
			return
		}
		for _, r := range rows {
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			csv := r.CSV()
			if contains(csv, "@") {
				t.Fatalf("value leaked into CSV: %s", csv)
			}
		}
	})
}

func TestConformalCoverage(t *testing.T) {
	rows := GenerateV2(11, 20000)
	// Heuristic score: key_overlap as pseudo-priority.
	scores := make([]float64, len(rows))
	labels := make([]int, len(rows))
	for i, r := range rows {
		scores[i] = r.Features[15] // key_overlap_other
		labels[i] = r.Label.Binary()
	}
	q := ConformalThreshold(scores[:10000], labels[:10000], 0.1)
	cov := Coverage(scores[10000:], labels[10000:], q)
	if cov < 0.85 || cov > 0.97 {
		t.Fatalf("coverage %.3f q %.3f", cov, q)
	}
	if len(PredictionSet(0.99, q)) == 0 {
		t.Fatal("empty set for extreme score")
	}
}

func TestOverlapNeverExceedsOne(t *testing.T) {
	for _, rows := range [][]Row{Generate(3, 20000), GenerateV2(3, 20000)} {
		for _, r := range rows {
			if r.Features[15] > 1 || r.Features[16] > 1 {
				t.Fatalf("jaccard >1: %v", r.Features[15:17])
			}
		}
	}
}

// Python/Go inference parity pin for v2 weights: same
// feature vector scored by Python tree-eval of the
// exported JSON must match Go Score.
func TestV2WeightsParityPin(t *testing.T) {
	data, err := os.ReadFile("../../../labs/ml/bola-rank-v2-weights.json")
	if err != nil {
		t.Skip("v2 weights not present")
	}
	m, err := LoadModel(data)
	if err != nil {
		t.Fatal(err)
	}
	f := []float64{1, 0, 3, 4, 1, 0, 0, 1, 1, 1, 0, 0, 0,
		0.98, 0.15, 0.92, 0.10, 3, 3, 0, 10, 2}
	s, err := m.Score(f)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(s-0.6800076394747532) > 1e-9 {
		t.Fatalf("parity score %.12f", s)
	}
}

func TestGlobalIDNotLabelLeak(t *testing.T) {
	for _, rows := range [][]Row{Generate(9, 40000), GenerateV2(9, 40000)} {
		conf, other := 0, 0
		for _, r := range rows {
			if r.Features[2] == float64(IDGlobalID) {
				if r.Label == LabelConfirmed {
					conf++
				} else {
					other++
				}
			}
		}
		if conf == 0 || other == 0 {
			t.Fatalf("global-id leak conf=%d other=%d", conf, other)
		}
	}
}
