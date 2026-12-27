package autorizeimport

// 2026-12-20: the reconciliation claimed in score.go's
// header, pinned as a test. ScoreVerdicts keeps
// uncertain/missing vulnerable cases out of FN;
// benchmanifest.ScoreExternal folds them in. On the
// same labels with no extra verdicts the two must
// reconcile exactly, and TP/FP/TN/precision/recall
// must agree — otherwise the Week 6 benchmark would
// quote two different numbers for one run.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

func TestScoreVerdictsReconcilesWithBenchManifest(t *testing.T) {
	truth := []GroundTruth{
		{CaseID: "tp", Vulnerable: true, Class: "read-bola"},
		{CaseID: "fn", Vulnerable: true, Class: "read-bola"},
		{CaseID: "unc-vuln", Vulnerable: true, Class: "delete-bola"},
		{CaseID: "miss-vuln", Vulnerable: true, Class: "delete-bola"},
		{CaseID: "fp", Vulnerable: false, Class: "shared-data"},
		{CaseID: "tn", Vulnerable: false, Class: "soft-200"},
		{CaseID: "unc-safe", Vulnerable: false, Class: "soft-200"},
		{CaseID: "miss-safe", Vulnerable: false, Class: "shared-data"},
	}
	res, err := Parse(strings.NewReader(
		"case_id,verdict\n" +
			"tp,Bypassed!\nfn,Is enforced!\nunc-vuln,Is enforced??\n" +
			"fp,Bypassed!\ntn,Is enforced!\nunc-safe,Is enforced??\n"))
	if err != nil {
		t.Fatal(err)
	}
	score, err := ScoreVerdicts(res, truth)
	if err != nil {
		t.Fatal(err)
	}
	boolp := func(b bool) *bool { return &b }
	var cases []benchmanifest.Case
	for i, g := range truth {
		cases = append(cases, benchmanifest.Case{
			ID: g.CaseID, Lab: "lab", Method: "GET",
			EndpointTemplate: "/x/{id}", ObjectRef: "obj-" + g.CaseID,
			Owner: "alice", Attacker: "bob", AccessType: "read",
			Vulnerable: boolp(g.Vulnerable),
		})
		_ = i
	}
	m := benchmanifest.Manifest{
		Version: "1", Protocol: "docs/autorize-benchmark-protocol.md",
		ProtocolHash: strings.Repeat("a", 64),
		LabVersions:  "lab v1", ToolVersions: "tool v1",
		SealedAt: "2026-12-20T10:00:00+05:00", Cases: cases,
	}
	ext, err := m.ScoreExternal(res.Map())
	if err != nil {
		t.Fatal(err)
	}
	c := score.Confusion
	if ext.TP != c.TP || ext.FP != c.FP || ext.TN != c.TN {
		t.Fatalf("TP/FP/TN diverge: ext=%+v score=%+v", ext, c)
	}
	if ext.FN != c.FN+c.UncertainVulnerable+c.MissingVulnerable {
		t.Fatalf("FN reconciliation: ext FN=%d, score FN=%d uncV=%d missV=%d",
			ext.FN, c.FN, c.UncertainVulnerable, c.MissingVulnerable)
	}
	if ext.Indeterminate != c.Uncertain || ext.Missing != c.Missing {
		t.Fatalf("uncertain/missing diverge: ext=%+v score=%+v", ext, c)
	}
	if score.Precision == nil || ext.Precision == nil || *ext.Precision != *score.Precision ||
		score.Recall == nil || ext.Recall == nil || *ext.Recall != *score.Recall {
		t.Fatalf("precision/recall diverge: ext=%v/%v score=%v/%v",
			ext.Precision, ext.Recall, score.Precision, score.Recall)
	}
}
