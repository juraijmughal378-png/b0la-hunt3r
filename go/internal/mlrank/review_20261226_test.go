package mlrank

import (
	"math"
	"strings"
	"testing"
)

func reviewRow(label Label, source string) Row {
	return Row{Features: make([]float64, len(FeatureNames)), Label: label, Source: source}
}

// Wave-8 review (2026-12-26): hand-built rows must not
// forge CSV rows or train unjudged as negative, candidate
// templates must not print secret segments, and metric
// inputs outside the score range are undefined.
func TestReviewCSVHandBuilt(t *testing.T) {
	for _, r := range []Row{
		reviewRow("unlabelled ", "export"),            // disguised unjudged
		reviewRow("confirmed", "synthetic\nforged,1"), // CSV row forgery
		reviewRow("whsec_plantedsecret", "export"),    // secret label
	} {
		line := r.CSV()
		if strings.Contains(line, "\n") || strings.Contains(line, "whsec_plantedsecret") {
			t.Errorf("CSV leaks/forges: %q", line)
		}
		parts := strings.Split(line, ",")
		if len(parts) != len(FeatureNames)+3 {
			t.Errorf("CSV columns = %d, want %d: %q", len(parts), len(FeatureNames)+3, line)
		}
		if parts[len(parts)-2] == "0" && r.Label != LabelConfirmed {
			t.Errorf("invalid/disguised label rendered binary 0 (trained as negative): %q", line)
		}
	}
	// Positive controls.
	if line := reviewRow(LabelUnlabelled, "export").CSV(); !strings.HasSuffix(line, ",unlabelled,,export") {
		t.Errorf("unlabelled CSV = %q", line)
	}
	if line := reviewRow(LabelConfirmed, "synthetic").CSV(); !strings.HasSuffix(line, ",confirmed,1,synthetic") {
		t.Errorf("confirmed CSV = %q", line)
	}
	if err := reviewRow("whsec_plantedsecret", "export").Validate(); err == nil ||
		strings.Contains(err.Error(), "whsec_plantedsecret") {
		t.Errorf("Validate error echoes label: %v", err)
	}
}

func TestReviewSummariseAndMetricsHandBuilt(t *testing.T) {
	s := Summarise([]Row{reviewRow("whsec_plantedsecret", "whsec_plantedsource")})
	for l := range s.ByLabel {
		if strings.Contains(string(l), "whsec_") {
			t.Errorf("ByLabel leaks secret key %q", l)
		}
	}
	for src := range s.BySource {
		if strings.Contains(src, "whsec_") {
			t.Errorf("BySource leaks secret key %q", src)
		}
	}
	ranked := []Ranked{{Row: reviewRow(LabelConfirmed, "synthetic"), Score: 2.5}}
	if !math.IsNaN(PrecisionAtK(ranked, 1)) || !math.IsNaN(NDCGAtK(ranked, 1)) {
		t.Error("out-of-range score produced a claimable metric")
	}
	ranked[0].Score = 0.9
	if PrecisionAtK(ranked, 1) != 1 || NDCGAtK(ranked, 1) != 1 {
		t.Error("valid ranked row metric broken")
	}
}

func TestReviewExtractDisguises(t *testing.T) {
	exchanges := []Exchange{
		{IdentityLabel: "alice", Method: "𝐃𝐄𝐋𝐄𝐓𝐄", URL: "https://lab.test/api/alice@example.com/whsec_plantedsecret/４２", Status: 200, ResponseBody: `{"𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝":"x","id":42}`},
		{IdentityLabel: "bob", Method: "DELETE", URL: "https://lab.test/api/alice@example.com/whsec_plantedsecret/42", Status: 200, ResponseBody: `{"id":42}`},
		{IdentityLabel: "ANON", Method: "DELETE", URL: "https://lab.test/api/alice@example.com/whsec_plantedsecret/42", Status: 401, ResponseBody: `{}`},
	}
	cands, err := ExtractCandidates(exchanges, "alice", "bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %d, want 1 (disguised method/ID split the group)", len(cands))
	}
	c := cands[0]
	if strings.Contains(c.Template, "alice@example.com") || strings.Contains(c.Template, "whsec_") {
		t.Errorf("template leaks secret segment: %q", c.Template)
	}
	feat := map[string]float64{}
	for i, n := range FeatureNames {
		feat[n] = c.Row.Features[i]
	}
	if feat["method_delete"] != 1 || feat["private_keys_owner"] != 1 || feat["status_anon_2xx"] != 0 {
		t.Errorf("features = delete %v private %v anon2xx %v, want 1/1/0",
			feat["method_delete"], feat["private_keys_owner"], feat["status_anon_2xx"])
	}
	// Lookalike owner/other collision is an error, not a merge.
	if _, err := Extract(exchanges, "alice", "аlice"); err == nil {
		t.Error("lookalike owner/other accepted")
	}
	if _, err := Extract(exchanges, "Anon", "bob"); err == nil {
		t.Error("anon-spelling owner accepted")
	}
}

func TestReviewLoadModelErrorNoEcho(t *testing.T) {
	_, err := LoadModel([]byte(`{"format":"whsec_plantedsecret","features":[],"trees":[]}`))
	if err == nil || strings.Contains(err.Error(), "whsec_plantedsecret") {
		t.Errorf("LoadModel error echoes format: %v", err)
	}
}
