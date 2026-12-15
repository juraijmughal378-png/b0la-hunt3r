package calibrate

import (
	"reflect"
	"testing"
)

// Hardening tests for boundary scorecards: perfect,
// all-quiet, all-signal, verdict-mismatch counting,
// empty inputs, and determinism under repetition and
// input reordering. Distinct module+subject keys are
// used throughout the determinism checks.

func hardeningWantScore(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %v", name, want)
	}
	if *got != want {
		t.Fatalf("%s = %v, want %v", name, *got, want)
	}
}

func hardeningWantUndefined(t *testing.T, name string, got *float64) {
	t.Helper()
	if got != nil {
		t.Fatalf("%s = %v, want nil (undefined)", name, *got)
	}
}

func hardeningWantMatrix(t *testing.T, m Metrics, tp, fp, fn, tn int) {
	t.Helper()
	if m.TruePositives != tp || m.FalsePositives != fp ||
		m.FalseNegatives != fn || m.TrueNegatives != tn {
		t.Fatalf("matrix TP/FP/FN/TN = %d/%d/%d/%d, want %d/%d/%d/%d",
			m.TruePositives, m.FalsePositives, m.FalseNegatives, m.TrueNegatives,
			tp, fp, fn, tn)
	}
}

func TestHardeningPerfectScore(t *testing.T) {
	cases := []Case{
		{ID: "p1", Module: "alpha", Subject: "/a", Expected: ExpectedSignal, ExpectedVerdict: "open"},
		{ID: "p2", Module: "alpha", Subject: "/b", Expected: ExpectedQuiet},
		{ID: "p3", Module: "beta", Subject: "/c", Expected: ExpectedSignal, ExpectedVerdict: "leak"},
		{ID: "p4", Module: "beta", Subject: "/d", Expected: ExpectedQuiet},
	}
	signals := []Signal{
		{Module: "alpha", Subject: "/a", Verdict: "open", Loud: boolPtr(true)},
		{Module: "beta", Subject: "/c", Verdict: "leak", Loud: boolPtr(false)},
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	hardeningWantMatrix(t, report.Overall, 2, 0, 0, 2)
	hardeningWantScore(t, "precision", report.Overall.Precision, 1)
	hardeningWantScore(t, "recall", report.Overall.Recall, 1)
	hardeningWantScore(t, "f1", report.Overall.F1, 1)
	if report.Overall.HighNoise {
		t.Fatal("perfect score must not be high noise")
	}
	if len(report.FalsePositives) != 0 || len(report.FalseNegatives) != 0 ||
		len(report.VerdictMismatches) != 0 || len(report.Unlabelled) != 0 {
		t.Fatalf("perfect score must have no entries: %+v", report)
	}
	if report.DuplicateCases != 0 || report.DuplicateSignals != 0 {
		t.Fatalf("unexpected duplicates: %+v", report)
	}
	if len(report.Modules) != 2 {
		t.Fatalf("modules = %+v, want 2", report.Modules)
	}
	for _, mod := range report.Modules {
		hardeningWantMatrix(t, mod.Metrics, 1, 0, 0, 1)
		hardeningWantScore(t, mod.Module+" precision", mod.Metrics.Precision, 1)
		hardeningWantScore(t, mod.Module+" recall", mod.Metrics.Recall, 1)
		hardeningWantScore(t, mod.Module+" f1", mod.Metrics.F1, 1)
	}
}

func TestHardeningAllQuiet(t *testing.T) {
	cases := []Case{
		{ID: "q1", Module: "alpha", Subject: "/a", Expected: ExpectedQuiet},
		{ID: "q2", Module: "alpha", Subject: "/b", Expected: ExpectedQuiet},
		{ID: "q3", Module: "beta", Subject: "/c", Expected: ExpectedQuiet},
	}

	t.Run("no signals observed", func(t *testing.T) {
		report, err := Analyze(cases, nil)
		if err != nil {
			t.Fatal(err)
		}
		hardeningWantMatrix(t, report.Overall, 0, 0, 0, 3)
		// Nothing predicted or expected to signal:
		// every derived score is undefined, not 0 or 1.
		hardeningWantUndefined(t, "precision", report.Overall.Precision)
		hardeningWantUndefined(t, "recall", report.Overall.Recall)
		hardeningWantUndefined(t, "f1", report.Overall.F1)
		if report.Overall.HighNoise {
			t.Fatal("all-quiet with no signals must not be high noise")
		}
		if len(report.FalsePositives) != 0 || len(report.FalseNegatives) != 0 ||
			len(report.VerdictMismatches) != 0 || len(report.Unlabelled) != 0 {
			t.Fatalf("unexpected entries: %+v", report)
		}
	})

	t.Run("every quiet case signals", func(t *testing.T) {
		signals := []Signal{
			{Module: "alpha", Subject: "/a", Verdict: "v1", Loud: boolPtr(true)},
			{Module: "alpha", Subject: "/b", Verdict: "v2", Loud: boolPtr(false)},
			{Module: "beta", Subject: "/c", Verdict: "v3", Loud: boolPtr(true)},
		}
		report, err := Analyze(cases, signals)
		if err != nil {
			t.Fatal(err)
		}
		hardeningWantMatrix(t, report.Overall, 0, 3, 0, 0)
		hardeningWantScore(t, "precision", report.Overall.Precision, 0)
		// No case was expected to signal, so recall
		// and F1 stay undefined even at precision 0.
		hardeningWantUndefined(t, "recall", report.Overall.Recall)
		hardeningWantUndefined(t, "f1", report.Overall.F1)
		if !report.Overall.HighNoise {
			t.Fatal("FP=3 TP=0 must be high noise")
		}
		if len(report.FalsePositives) != 3 || len(report.VerdictMismatches) != 0 {
			t.Fatalf("want 3 FP entries and no verdict mismatches: %+v", report)
		}
	})
}

func TestHardeningAllSignal(t *testing.T) {
	cases := []Case{
		{ID: "s1", Module: "alpha", Subject: "/a", Expected: ExpectedSignal, ExpectedVerdict: "open"},
		{ID: "s2", Module: "alpha", Subject: "/b", Expected: ExpectedSignal},
		{ID: "s3", Module: "beta", Subject: "/c", Expected: ExpectedSignal, ExpectedVerdict: "leak"},
	}

	t.Run("every signal observed", func(t *testing.T) {
		signals := []Signal{
			{Module: "alpha", Subject: "/a", Verdict: "open", Loud: boolPtr(true)},
			{Module: "alpha", Subject: "/b", Verdict: "anything", Loud: boolPtr(true)},
			{Module: "beta", Subject: "/c", Verdict: "leak", Loud: boolPtr(true)},
		}
		report, err := Analyze(cases, signals)
		if err != nil {
			t.Fatal(err)
		}
		hardeningWantMatrix(t, report.Overall, 3, 0, 0, 0)
		hardeningWantScore(t, "precision", report.Overall.Precision, 1)
		hardeningWantScore(t, "recall", report.Overall.Recall, 1)
		hardeningWantScore(t, "f1", report.Overall.F1, 1)
		if len(report.VerdictMismatches) != 0 {
			t.Fatalf("unexpected verdict mismatches: %+v", report.VerdictMismatches)
		}
	})

	t.Run("no signal observed", func(t *testing.T) {
		report, err := Analyze(cases, []Signal{})
		if err != nil {
			t.Fatal(err)
		}
		hardeningWantMatrix(t, report.Overall, 0, 0, 3, 0)
		// Nothing predicted: precision undefined,
		// recall a defined 0, F1 undefined.
		hardeningWantUndefined(t, "precision", report.Overall.Precision)
		hardeningWantScore(t, "recall", report.Overall.Recall, 0)
		hardeningWantUndefined(t, "f1", report.Overall.F1)
		if report.Overall.HighNoise {
			t.Fatal("FN-only must not be high noise (FP=0 TP=0)")
		}
		if len(report.FalseNegatives) != 3 || len(report.VerdictMismatches) != 0 {
			t.Fatalf("want 3 FN entries and no verdict mismatches: %+v", report)
		}
		// FN entries sorted by module then subject.
		wantIDs := []string{"s1", "s2", "s3"}
		for i, entry := range report.FalseNegatives {
			if entry.CaseID != wantIDs[i] {
				t.Fatalf("FN[%d] = %q, want %q (all: %+v)", i, entry.CaseID, wantIDs[i], report.FalseNegatives)
			}
		}
	})
}

func TestHardeningVerdictMismatchCounts(t *testing.T) {
	cases := []Case{
		// Exact verdict match: no mismatch.
		{ID: "v1", Module: "alpha", Subject: "/match", Expected: ExpectedSignal, ExpectedVerdict: "open"},
		// Single wrong verdict: one mismatch, still TP.
		{ID: "v2", Module: "alpha", Subject: "/wrong", Expected: ExpectedSignal, ExpectedVerdict: "open"},
		// Multi-verdict set containing the expected
		// verdict: no mismatch.
		{ID: "v3", Module: "beta", Subject: "/multi-hit", Expected: ExpectedSignal, ExpectedVerdict: "leak"},
		// Multi-verdict set without the expected
		// verdict: one mismatch naming the whole set.
		{ID: "v4", Module: "beta", Subject: "/multi-miss", Expected: ExpectedSignal, ExpectedVerdict: "leak"},
		// No expected verdict: any verdict is fine.
		{ID: "v5", Module: "beta", Subject: "/any", Expected: ExpectedSignal},
		// Expected verdict but never observed: FN,
		// not a verdict mismatch.
		{ID: "v6", Module: "gamma", Subject: "/absent", Expected: ExpectedSignal, ExpectedVerdict: "open"},
		// Quiet case that signals: FP, not a verdict
		// mismatch, even with an expected verdict set.
		{ID: "v7", Module: "gamma", Subject: "/quiet", Expected: ExpectedQuiet, ExpectedVerdict: "open"},
	}
	signals := []Signal{
		{Module: "alpha", Subject: "/match", Verdict: "open", Loud: boolPtr(true)},
		{Module: "alpha", Subject: "/wrong", Verdict: "inconclusive", Loud: boolPtr(true)},
		{Module: "beta", Subject: "/multi-hit", Verdict: "other", Loud: boolPtr(true)},
		{Module: "beta", Subject: "/multi-hit", Verdict: "leak", Loud: boolPtr(false)},
		{Module: "beta", Subject: "/multi-miss", Verdict: "zeta", Loud: boolPtr(true)},
		{Module: "beta", Subject: "/multi-miss", Verdict: "beta-verdict", Loud: boolPtr(true)},
		{Module: "beta", Subject: "/any", Verdict: "whatever", Loud: boolPtr(true)},
		{Module: "gamma", Subject: "/quiet", Verdict: "open", Loud: boolPtr(true)},
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	// Mismatched verdicts still count as true
	// positives; only v6 is FN and only v7 is FP.
	hardeningWantMatrix(t, report.Overall, 5, 1, 1, 0)
	if len(report.VerdictMismatches) != 2 {
		t.Fatalf("verdict mismatches = %d, want 2: %+v",
			len(report.VerdictMismatches), report.VerdictMismatches)
	}
	// Sorted by module then subject: alpha//wrong
	// before beta//multi-miss.
	first, second := report.VerdictMismatches[0], report.VerdictMismatches[1]
	if first.CaseID != "v2" || first.Verdict != "inconclusive" ||
		first.Detail != "expected verdict open" {
		t.Fatalf("first mismatch = %+v", first)
	}
	if second.CaseID != "v4" || second.Verdict != "beta-verdict,zeta" ||
		second.Detail != "expected verdict leak" {
		t.Fatalf("second mismatch = %+v", second)
	}
	if len(report.FalseNegatives) != 1 || report.FalseNegatives[0].CaseID != "v6" {
		t.Fatalf("false negatives = %+v, want only v6", report.FalseNegatives)
	}
	if len(report.FalsePositives) != 1 || report.FalsePositives[0].CaseID != "v7" {
		t.Fatalf("false positives = %+v, want only v7", report.FalsePositives)
	}
	if len(report.Unlabelled) != 0 {
		t.Fatalf("unlabelled = %+v, want none", report.Unlabelled)
	}
}

func TestHardeningEmptyTruthAndSignals(t *testing.T) {
	t.Run("nil and empty are equivalent", func(t *testing.T) {
		for _, pair := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
			var cases []Case
			var signals []Signal
			if pair[0] == 1 {
				cases = []Case{}
			}
			if pair[1] == 1 {
				signals = []Signal{}
			}
			report, err := Analyze(cases, signals)
			if err != nil {
				t.Fatalf("cases nil=%v signals nil=%v: %v", cases == nil, signals == nil, err)
			}
			hardeningWantMatrix(t, report.Overall, 0, 0, 0, 0)
			hardeningWantUndefined(t, "precision", report.Overall.Precision)
			hardeningWantUndefined(t, "recall", report.Overall.Recall)
			hardeningWantUndefined(t, "f1", report.Overall.F1)
			if report.Overall.HighNoise {
				t.Fatal("empty report must not be high noise")
			}
			if len(report.Modules) != 0 || len(report.FalsePositives) != 0 ||
				len(report.FalseNegatives) != 0 || len(report.VerdictMismatches) != 0 ||
				len(report.Unlabelled) != 0 {
				t.Fatalf("empty report has entries: %+v", report)
			}
			if report.DuplicateCases != 0 || report.DuplicateSignals != 0 {
				t.Fatalf("empty report has duplicates: %+v", report)
			}
		}
	})

	t.Run("empty truth with signals is all unlabelled", func(t *testing.T) {
		signals := []Signal{
			{Module: "beta", Subject: "/b", Verdict: "v2", Loud: boolPtr(true)},
			{Module: "alpha", Subject: "/a", Verdict: "v1", Loud: boolPtr(false)},
			{Module: "alpha", Subject: "/a", Verdict: "v0", Loud: boolPtr(true)},
		}
		report, err := Analyze(nil, signals)
		if err != nil {
			t.Fatal(err)
		}
		// Unlabelled signals never enter the matrix.
		hardeningWantMatrix(t, report.Overall, 0, 0, 0, 0)
		hardeningWantUndefined(t, "precision", report.Overall.Precision)
		hardeningWantUndefined(t, "recall", report.Overall.Recall)
		hardeningWantUndefined(t, "f1", report.Overall.F1)
		if len(report.Unlabelled) != 3 {
			t.Fatalf("unlabelled = %+v, want 3", report.Unlabelled)
		}
		// Sorted by module, subject, then verdict.
		want := []Entry{
			{Module: "alpha", Subject: "/a", Verdict: "v0"},
			{Module: "alpha", Subject: "/a", Verdict: "v1"},
			{Module: "beta", Subject: "/b", Verdict: "v2"},
		}
		for i, entry := range report.Unlabelled {
			if entry.Module != want[i].Module || entry.Subject != want[i].Subject ||
				entry.Verdict != want[i].Verdict {
				t.Fatalf("unlabelled[%d] = %+v, want module/subject/verdict of %+v",
					i, entry, want[i])
			}
		}
		// Signal-only modules still appear, with an
		// all-zero, all-undefined scorecard.
		if len(report.Modules) != 2 || report.Modules[0].Module != "alpha" ||
			report.Modules[1].Module != "beta" {
			t.Fatalf("modules = %+v, want [alpha beta]", report.Modules)
		}
		for _, mod := range report.Modules {
			hardeningWantMatrix(t, mod.Metrics, 0, 0, 0, 0)
			hardeningWantUndefined(t, mod.Module+" precision", mod.Metrics.Precision)
			hardeningWantUndefined(t, mod.Module+" recall", mod.Metrics.Recall)
			hardeningWantUndefined(t, mod.Module+" f1", mod.Metrics.F1)
		}
	})

	t.Run("truth with empty signals", func(t *testing.T) {
		cases := []Case{
			{ID: "e1", Module: "alpha", Subject: "/a", Expected: ExpectedSignal},
			{ID: "e2", Module: "alpha", Subject: "/b", Expected: ExpectedQuiet},
		}
		report, err := Analyze(cases, []Signal{})
		if err != nil {
			t.Fatal(err)
		}
		hardeningWantMatrix(t, report.Overall, 0, 0, 1, 1)
		hardeningWantUndefined(t, "precision", report.Overall.Precision)
		hardeningWantScore(t, "recall", report.Overall.Recall, 0)
		hardeningWantUndefined(t, "f1", report.Overall.F1)
	})

	t.Run("parsed empty envelopes score empty", func(t *testing.T) {
		cases, err := ParseTruth([]byte(`{"schema_version":1,"cases":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		signals, err := ParseSignals([]byte(`{"schema_version":1,"signals":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		report, err := Analyze(cases, signals)
		if err != nil {
			t.Fatal(err)
		}
		hardeningWantMatrix(t, report.Overall, 0, 0, 0, 0)
		if len(report.Modules) != 0 {
			t.Fatalf("modules = %+v, want none", report.Modules)
		}
	})

	t.Run("whitespace-only fields are empty and rejected", func(t *testing.T) {
		if _, err := Analyze([]Case{
			{ID: " ", Module: "alpha", Subject: "/a", Expected: ExpectedQuiet},
		}, nil); err == nil {
			t.Fatal("whitespace-only case id must be rejected")
		}
		if _, err := Analyze(nil, []Signal{
			{Module: "alpha", Subject: "  ", Verdict: "v", Loud: boolPtr(true)},
		}); err == nil {
			t.Fatal("whitespace-only signal subject must be rejected")
		}
		if _, err := Analyze(nil, []Signal{
			{Module: "alpha", Subject: "/a", Verdict: " ", Loud: boolPtr(true)},
		}); err == nil {
			t.Fatal("whitespace-only signal verdict must be rejected")
		}
	})
}

func TestHardeningDeterministic(t *testing.T) {
	cases := []Case{
		{ID: "d1", Module: "gamma", Subject: "/g1", Expected: ExpectedSignal, ExpectedVerdict: "open", Note: "n1"},
		{ID: "d2", Module: "alpha", Subject: "/a1", Expected: ExpectedQuiet, Note: "n2"},
		{ID: "d3", Module: "beta", Subject: "/b1", Expected: ExpectedSignal, ExpectedVerdict: "leak"},
		{ID: "d4", Module: "alpha", Subject: "/a2", Expected: ExpectedSignal},
		{ID: "d5", Module: "beta", Subject: "/b2", Expected: ExpectedQuiet},
		{ID: "d6", Module: "gamma", Subject: "/g2", Expected: ExpectedQuiet},
	}
	signals := []Signal{
		{Module: "beta", Subject: "/b1", Verdict: "other", Loud: boolPtr(true)},
		{Module: "alpha", Subject: "/a1", Verdict: "noise", Loud: boolPtr(true)},
		{Module: "delta", Subject: "/x", Verdict: "unlabelled", Loud: boolPtr(false)},
		{Module: "gamma", Subject: "/g1", Verdict: "open", Loud: boolPtr(true)},
		{Module: "beta", Subject: "/b1", Verdict: "second", Loud: boolPtr(false)},
		{Module: "alpha", Subject: "/a2", Verdict: "hit", Loud: boolPtr(true)},
	}
	casesBefore := append([]Case(nil), cases...)
	signalsBefore := append([]Signal(nil), signals...)

	baseline, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	// Sanity: the fixture exercises every entry list.
	hardeningWantMatrix(t, baseline.Overall, 3, 1, 0, 2)
	if len(baseline.VerdictMismatches) != 1 || len(baseline.Unlabelled) != 1 ||
		len(baseline.FalsePositives) != 1 || len(baseline.Modules) != 4 {
		t.Fatalf("fixture does not exercise all lists: %+v", baseline)
	}

	// Repeated runs over map-backed internals must
	// produce byte-identical reports.
	for run := 0; run < 50; run++ {
		got, err := Analyze(cases, signals)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, baseline) {
			t.Fatalf("run %d differs:\n got %+v\nwant %+v", run, got, baseline)
		}
	}

	// Reversed input order must not change the report.
	reversedCases := make([]Case, len(cases))
	for i, c := range cases {
		reversedCases[len(cases)-1-i] = c
	}
	reversedSignals := make([]Signal, len(signals))
	for i, s := range signals {
		reversedSignals[len(signals)-1-i] = s
	}
	got, err := Analyze(reversedCases, reversedSignals)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed input differs:\n got %+v\nwant %+v", got, baseline)
	}

	// Every rotation of both inputs must agree too.
	for shift := 1; shift < len(cases); shift++ {
		rotCases := append(append([]Case(nil), cases[shift:]...), cases[:shift]...)
		rotSignals := append(append([]Signal(nil), signals[shift:]...), signals[:shift]...)
		got, err := Analyze(rotCases, rotSignals)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, baseline) {
			t.Fatalf("rotation %d differs:\n got %+v\nwant %+v", shift, got, baseline)
		}
	}

	// Inputs are never mutated.
	if !reflect.DeepEqual(cases, casesBefore) {
		t.Fatalf("cases mutated: %+v", cases)
	}
	if !reflect.DeepEqual(signals, signalsBefore) {
		t.Fatalf("signals mutated: %+v", signals)
	}
}
