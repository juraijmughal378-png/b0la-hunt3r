package mlrank

// Adversarial review 2026-12-28 (wave AF, second pass):
// extract identity folding, and model-load garbage.

import (
	"encoding/json"
	"fmt"
	"testing"
)

// Extract folds identity labels (case/homoglyph/fullwidth
// via proofcontract), so an owner recorded as "ALICE"
// groups as the owner view. ExtractCandidates re-derived
// templates with an exact string comparison against the
// owner argument, so the same export that Extract accepts
// failed candidate extraction with a row/template
// mismatch — the ranking command's only path.
func TestReview20261228bExtractCandidatesFoldedOwner(t *testing.T) {
	exchanges := []Exchange{
		{IdentityLabel: "ALICE", Method: "GET", URL: "https://lab.test/api/notes/42", Status: 200, ResponseBody: `{"id":42,"email":"a"}`},
		{IdentityLabel: "Bob", Method: "GET", URL: "https://lab.test/api/notes/42", Status: 200, ResponseBody: `{"id":42,"email":"a"}`},
		{IdentityLabel: "anon", Method: "GET", URL: "https://lab.test/api/notes/42", Status: 401, ResponseBody: `{}`},
	}
	cands, err := ExtractCandidates(exchanges, "alice", "bob")
	if err != nil {
		t.Fatalf("folded owner labels refused: %v", err)
	}
	if len(cands) != 1 || cands[0].Template != "/api/notes/{id}" {
		t.Fatalf("candidates = %+v, want one /api/notes/{id}", cands)
	}
	// Positive control: exact labels still work.
	exchanges[0].IdentityLabel = "alice"
	exchanges[1].IdentityLabel = "bob"
	if cands, err := ExtractCandidates(exchanges, "alice", "bob"); err != nil || len(cands) != 1 {
		t.Errorf("exact labels: cands %d err %v", len(cands), err)
	}
}

func review20261228bWeights(t *testing.T, trees string) []byte {
	t.Helper()
	feats, err := json.Marshal(FeatureNames)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf(
		`{"format":"bola-rank-weights/v1","features":%s,"trees":%s}`,
		feats, trees))
}

// ParseExport rejects duplicate JSON keys because Go's
// decoder silently keeps the last one — a file a reviewer
// reads as one identity extracts as another. LoadModel
// used plain Unmarshal, so duplicate "trees" (or a
// duplicate leaf_value) silently replaced the reviewed
// ensemble with a second one scoring the opposite way.
func TestReview20261228bLoadModelRejectsDuplicateKeys(t *testing.T) {
	feats, err := json.Marshal(FeatureNames)
	if err != nil {
		t.Fatal(err)
	}
	dupTrees := []byte(fmt.Sprintf(
		`{"format":"bola-rank-weights/v1","features":%s,`+
			`"trees":[{"leaf_value":-10}],"trees":[{"leaf_value":10}]}`,
		feats))
	if _, err := LoadModel(dupTrees); err == nil {
		t.Error("duplicate trees key accepted; second ensemble silently wins")
	}
	dupLeaf := review20261228bWeights(t,
		`[{"leaf_value":-10,"leaf_value":10}]`)
	if _, err := LoadModel(dupLeaf); err == nil {
		t.Error("duplicate leaf_value key accepted")
	}
	// Positive control: the same weights without
	// duplicates load and score as reviewed.
	m, err := LoadModel(review20261228bWeights(t, `[{"leaf_value":-10}]`))
	if err != nil {
		t.Fatalf("clean weights refused: %v", err)
	}
	s, err := m.Score(make([]float64, len(FeatureNames)))
	if err != nil || s > 0.001 {
		t.Errorf("clean model score = %v err %v, want ~0", s, err)
	}
}

// A hand-built zero Model (never through LoadModel, which
// rejects treeless weights) scored every row exactly 0.5:
// a plausible-looking priority from no model at all.
func TestReview20261228bZeroModelScoreErrors(t *testing.T) {
	var m Model
	if s, err := m.Score(make([]float64, len(FeatureNames))); err == nil {
		t.Errorf("zero model scored %v, want error", s)
	}
	if _, err := m.Rank([]Row{reviewRow(LabelUnlabelled, "export")}); err == nil {
		t.Error("zero model ranked rows, want error")
	}
}
