package autorizeimport

import (
	"strings"
	"testing"
)

// Lane N 2026-12-31 wave3.
//
// Secret labels: validClass claimed a class could
// never smuggle a pasted token into a report, but
// token-shaped classes (ghp_..., sk-..., xoxb-...,
// AKIA...) passed the charset check and the
// credential-field check (which looks for words like
// "token", not token shapes), then printed verbatim
// in the per-class Markdown table.
func TestLaneNSecretShapedClassRefused20261231(t *testing.T) {
	for _, class := range []string{
		"ghp_plantedsecretvalue", "gho_plantedsecretvalue",
		"github_pat_plantedsecret", "sk-plantedsecretvalue",
		"sk_live_plantedsecret", "xoxb-plantedsecretvalue",
		"AKIA0123456789ABCDEF", "whsec_plantedsecretvalue",
	} {
		_, err := ScoreVerdicts(
			Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
			[]GroundTruth{{CaseID: "case-1", Vulnerable: true, Class: class}})
		if err == nil {
			t.Errorf("class %q accepted, want refusal", class)
		} else if strings.Contains(err.Error(), class) {
			t.Errorf("class %q echoed in error: %v", class, err)
		}
	}
	// Positive controls: ordinary strata, including the
	// credential-adjacent ones the package deliberately
	// allows as classes, still score and render.
	for _, class := range []string{"read-bola", "jwt-none", "session-fixation"} {
		sc, err := ScoreVerdicts(
			Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
			[]GroundTruth{{CaseID: "case-1", Vulnerable: true, Class: class}})
		if err != nil {
			t.Errorf("control class %q refused: %v", class, err)
		} else if !strings.Contains(sc.Markdown(), class) {
			t.Errorf("control class %q missing from Markdown", class)
		}
	}
}

// Ratio recount / small-sample honesty: Markdown
// printed a hand-built Wilson interval verbatim, so
// TP=1/FP=1 could carry a [0.490,0.510] "95% CI" —
// certainty two cases cannot give. JSON already
// recounts intervals exactly; Markdown must render
// the interval its own counts imply, never a stated
// narrower one.
func TestLaneNMarkdownWilsonRecount20261231(t *testing.T) {
	half := 0.5
	narrow := &Interval{Low: 0.49, High: 0.51}
	s := BenchmarkScore{}
	s.TP, s.FP, s.Total, s.Vulnerable, s.Safe, s.Matched = 1, 1, 2, 2, 0, 2
	s.Precision, s.Recall = &half, &half
	s.PrecisionWilson95, s.RecallWilson95 = narrow, narrow
	md := s.Markdown()
	if strings.Contains(md, "0.490-0.510") {
		t.Errorf("fake narrow Wilson interval rendered:\n%s", md)
	}
	// The true Wilson interval for 1/2 is wide
	// (about 0.095-0.905); it, or no interval, must show.
	if strings.Contains(md, "Wilson 95% CI") &&
		!strings.Contains(md, "0.095-0.905") {
		t.Errorf("Wilson interval not recounted from counts:\n%s", md)
	}
	// Positive control: a real scored result keeps its
	// (already exact) interval in Markdown.
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
		[]GroundTruth{{CaseID: "case-1", Vulnerable: true},
			{CaseID: "case-2", Vulnerable: false}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sc.Markdown(), "Wilson 95% CI") {
		t.Errorf("scored Markdown lost Wilson interval:\n%s", sc.Markdown())
	}
	// Duplicate lines control: the same verdict line
	// twice in a CSV export is refused, never counted
	// twice.
	if _, err := ParseCSV(strings.NewReader(
		"case_id,verdict\ncase-1,Bypassed!\ncase-1,Bypassed!\n")); err == nil {
		t.Error("duplicate CSV verdict line accepted")
	}
}

// Wave 2 ratio recount: per-class Markdown rows
// printed stated precision/recall/F1 verbatim, so a
// class with TP=0/FP=2 rendered precision/recall/F1
// 1.000 beside its own counts. Per-class metrics
// must recount from the class counts, as the
// sensitivity rows already do.
func TestLaneNPerClassMarkdownRecount20261231(t *testing.T) {
	one := 1.0
	s := BenchmarkScore{ByClass: []ClassScore{{Class: "read-bola"}}}
	s.ByClass[0].FP, s.ByClass[0].Total, s.ByClass[0].Safe = 2, 2, 2
	s.ByClass[0].Precision, s.ByClass[0].Recall, s.ByClass[0].F1 = &one, &one, &one
	md := s.Markdown()
	if strings.Contains(md, "| read-bola | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 |") {
		t.Errorf("per-class ratios contradicting counts rendered:\n%s", md)
	}
	if !strings.Contains(md, "| read-bola | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0.000 |") {
		t.Errorf("per-class precision not recounted to 0:\n%s", md)
	}
	// Control: a real per-class score renders its
	// exact figures.
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
		[]GroundTruth{{CaseID: "case-1", Vulnerable: true, Class: "read-bola"},
			{CaseID: "case-2", Vulnerable: false, Class: "read-bola"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sc.Markdown(), "| read-bola | 2 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |") {
		t.Errorf("control per-class row changed:\n%s", sc.Markdown())
	}
}

// Wave 3 secret labels: a secret-shaped case ID
// passed validCaseID, then printed in Missing/Extra
// ID lists and duplicate errors. IDs are labels,
// never secrets; token-replay style case names (a
// documented legitimate shape) stay legal.
func TestLaneNSecretCaseIDRefused20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	if _, err := ParseCSV(strings.NewReader(
		"case_id,verdict\n" + secret + ",Bypassed!\n")); err == nil {
		t.Error("secret-shaped case ID imported")
	} else if strings.Contains(err.Error(), secret) {
		t.Errorf("secret case ID echoed: %v", err)
	}
	if _, err := ScoreVerdicts(Result{},
		[]GroundTruth{{CaseID: secret, Vulnerable: true}}); err == nil {
		t.Error("secret-shaped ground-truth case ID scored")
	}
	res, err := ParseCSV(strings.NewReader(
		"case_id,verdict\ntoken-replay-1,Bypassed!\n"))
	if err != nil || res.Map()["token-replay-1"] != Positive {
		t.Errorf("control token-replay case refused: %v %v", res, err)
	}
}
