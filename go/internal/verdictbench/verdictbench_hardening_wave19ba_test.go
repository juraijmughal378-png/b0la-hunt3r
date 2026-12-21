package verdictbench

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Hardening wave 19 BA (2026-12-20).

// A case ID that is not valid UTF-8 slips past the control
// scan (each bad byte decodes as U+FFFD) and would render
// as raw bytes in Text and be silently rewritten by JSON
// manifest encoding. Reject it; valid unicode IDs stay legal.
func TestWave19BAInvalidUTF8CaseIDRejected(t *testing.T) {
	for _, id := range []string{"case-\xff", "\xc3\x28", "ok-\xe2\x82"} {
		if _, err := Run([]Case{wave28Case(id, false)},
			similarity.DefaultConfig(), 1, nil); err == nil {
			t.Errorf("case ID %q accepted, want invalid-UTF-8 rejection", id)
		}
	}
	if _, err := Run([]Case{wave28Case("cäsé-ü", false)},
		similarity.DefaultConfig(), 1, nil); err != nil {
		t.Fatalf("valid unicode case ID rejected: %v", err)
	}
}

// Text folds the verdict fields too, not just ID/rule/label:
// a hand-built report must not forge lines through a verdict
// string, and impossible similarity/metric figures render
// clamped to the ranges Run can produce.
func TestWave19BATextFoldsVerdictsAndClampsFigures(t *testing.T) {
	over, under, neg := 1.5, -0.25, -3.0
	r := Report{
		CorpusSize: 0, VulnerableCount: 99, Iterations: MaxIterations + 5000,
		Similarity: Metrics{TruePositives: 1, Precision: &over, Recall: &under,
			F1: &over, FlagsPerTP: &neg},
		Cases: []CaseResult{{
			ID:               "c1",
			Similarity:       similarity.Result{Verdict: "Bypassed!\n  forged GT yes", Similarity: math.NaN()},
			OracleVerdict:    oracle.Verdict("CONFIRMED\u202eforged"),
			OracleReportable: true,
		}, {
			ID:            "c2",
			Similarity:    similarity.Result{Verdict: similarity.Bypassed, Similarity: 7.5},
			OracleVerdict: oracle.NotConfirmed,
		}},
	}
	text := r.Text()
	for _, bad := range []string{"\n  forged", "\u202e", "NaN", "1.500", "-0.250",
		"-3.000", "sim 7.500", "15000", "cases: 0 "} {
		if strings.Contains(text, bad) {
			t.Errorf("Text contains %q:\n%s", bad, text)
		}
	}
	// Corpus size covers the listed cases, iterations clamp
	// to the cap, similarity clamps into [0,1].
	for _, want := range []string{"cases: 2 (2 ground-truth vulnerable",
		"10000 iterations", "sim 0.000", "sim 1.000",
		"precision 1.000, recall 0.000, F1 1.000"} {
		if !strings.Contains(text, want) {
			t.Errorf("Text missing %q:\n%s", want, text)
		}
	}
}

// Corpus and ManifestSkeleton calls are deeply independent:
// mutating slices, private values, the fresh-replay pointer
// target or manifest labels of one call must not leak into
// the next (shared backing would corrupt later runs).
func TestWave19BACorpusAndManifestDeepIndependence(t *testing.T) {
	a := Corpus()
	for i := range a {
		if len(a[i].Oracle.PrivateValues) > 0 {
			a[i].Oracle.PrivateValues[0].Value = "mutated@example.test"
		}
		if len(a[i].Oracle.BaselineBodies) > 0 {
			a[i].Oracle.BaselineBodies[0] = "mutated"
		}
		if a[i].Fresh != nil {
			a[i].Fresh.Replay.Exchange.ResponseBody = "mutated"
		}
		a[i].Cross.Body = "mutated"
	}
	b := Corpus()
	for _, c := range b {
		if c.Cross.Body == "mutated" ||
			(c.Fresh != nil && c.Fresh.Replay.Exchange.ResponseBody == "mutated") {
			t.Fatalf("Corpus calls share storage at %q", c.ID)
		}
		for _, pv := range c.Oracle.PrivateValues {
			if pv.Value == "mutated@example.test" {
				t.Fatalf("Corpus calls share PrivateValues at %q", c.ID)
			}
		}
		for _, body := range c.Oracle.BaselineBodies {
			if body == "mutated" {
				t.Fatalf("Corpus calls share BaselineBodies at %q", c.ID)
			}
		}
	}
	// A fresh corpus still scores the pinned shape.
	report, err := Run(b, similarity.DefaultConfig(), 1, nil)
	if err != nil || report.CorpusSize != len(b) {
		t.Fatalf("fresh corpus run = %+v, %v", report.CorpusSize, err)
	}

	m1 := ManifestSkeleton()
	*m1.Cases[0].Vulnerable = !*m1.Cases[0].Vulnerable
	m1.Cases[0].ID = "mutated"
	m2 := ManifestSkeleton()
	if m2.Cases[0].ID == "mutated" ||
		*m2.Cases[0].Vulnerable != b[0].Vulnerable {
		t.Fatal("ManifestSkeleton calls share storage")
	}
	// Skeleton IDs and labels track the corpus exactly, in order.
	if len(m2.Cases) != len(b) {
		t.Fatalf("skeleton cases %d != corpus %d", len(m2.Cases), len(b))
	}
	for i, c := range b {
		if m2.Cases[i].ID != c.ID || *m2.Cases[i].Vulnerable != c.Vulnerable {
			t.Fatalf("skeleton case %d = %q/%v, corpus %q/%v",
				i, m2.Cases[i].ID, *m2.Cases[i].Vulnerable, c.ID, c.Vulnerable)
		}
	}
}

// Run must not mutate the caller's config slices or the
// fresh-replay input behind the pointer.
func TestWave19BARunDoesNotMutateConfigOrFresh(t *testing.T) {
	cfg := similarity.DefaultConfig()
	cfg.DenyPatterns = append([]string(nil), cfg.DenyPatterns...)
	wantCfg := cfg
	wantCfg.DenyPatterns = append([]string(nil), cfg.DenyPatterns...)

	cases := Corpus()
	var freshBefore oracle.Input
	found := false
	for i := range cases {
		if cases[i].Fresh != nil {
			freshBefore = *cases[i].Fresh
			found = true
		}
	}
	if !found {
		t.Fatal("corpus has no fresh-replay case")
	}
	if _, err := Run(cases, cfg, 2, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, wantCfg) {
		t.Fatalf("Run mutated config: %+v", cfg)
	}
	for i := range cases {
		if cases[i].Fresh != nil &&
			!reflect.DeepEqual(*cases[i].Fresh, freshBefore) {
			t.Fatalf("Run mutated fresh input of %q", cases[i].ID)
		}
	}
}
