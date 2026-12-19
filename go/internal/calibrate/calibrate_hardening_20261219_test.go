package calibrate

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// 2026-12-19 adversarial hardening: metric invariants
// under randomised fixtures, indeterminate (undefined
// score / inconclusive verdict) handling, and operator
// text leakage through errors and non-surfaced report
// fields.

func h19Score(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %v", name, want)
	}
	if math.IsNaN(*got) || math.IsInf(*got, 0) || math.Abs(*got-want) > 1e-12 {
		t.Fatalf("%s = %v, want %v", name, *got, want)
	}
}

func h19CheckScores(t *testing.T, label string, m Metrics) {
	t.Helper()
	if m.TruePositives < 0 || m.FalsePositives < 0 ||
		m.FalseNegatives < 0 || m.TrueNegatives < 0 {
		t.Fatalf("%s: negative count in %+v", label, m)
	}
	// A score is defined exactly when its denominator
	// is non-zero; undefined must stay nil, never 0/1.
	if (m.TruePositives+m.FalsePositives > 0) != (m.Precision != nil) {
		t.Fatalf("%s: precision definedness wrong: %+v", label, m)
	}
	if (m.TruePositives+m.FalseNegatives > 0) != (m.Recall != nil) {
		t.Fatalf("%s: recall definedness wrong: %+v", label, m)
	}
	if (m.Precision != nil && m.Recall != nil) != (m.F1 != nil) {
		t.Fatalf("%s: F1 definedness wrong: %+v", label, m)
	}
	if m.Precision != nil {
		h19Score(t, label+" precision", m.Precision,
			float64(m.TruePositives)/float64(m.TruePositives+m.FalsePositives))
	}
	if m.Recall != nil {
		h19Score(t, label+" recall", m.Recall,
			float64(m.TruePositives)/float64(m.TruePositives+m.FalseNegatives))
	}
	if m.F1 != nil {
		p, r := *m.Precision, *m.Recall
		want := 0.0
		if p+r > 0 {
			want = 2 * p * r / (p + r)
		}
		h19Score(t, label+" f1", m.F1, want)
		// Harmonic mean never exceeds either input.
		if *m.F1 > math.Max(p, r)+1e-12 {
			t.Fatalf("%s: F1 %v above max(precision,recall)", label, *m.F1)
		}
	}
	for _, s := range []*float64{m.Precision, m.Recall, m.F1} {
		if s != nil && (*s < 0 || *s > 1) {
			t.Fatalf("%s: score %v outside [0,1]", label, *s)
		}
	}
	if m.HighNoise != (m.FalsePositives > m.TruePositives) {
		t.Fatalf("%s: HighNoise wrong: %+v", label, m)
	}
}

// Randomised fixtures checked against an independent
// oracle built from the construction sets, plus the
// cross-field invariants a scorecard must always keep:
// module sums equal the overall matrix, entry lists
// match their counts, unlabelled signals never enter
// the matrix, duplicates never double-count a subject.
func TestH19MetricInvariantsRandomised(t *testing.T) {
	// Deterministic LCG: no external entropy, failures
	// reproduce exactly.
	state := uint32(0xB01A2026)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	modules := []string{"alpha", "beta", "gamma"}
	for trial := 0; trial < 300; trial++ {
		var cases []Case
		var signals []Signal
		// Oracle: distinct labelled key -> expected,
		// and the set of keys with any observed signal.
		labelled := map[key]string{}
		observed := map[key]bool{}
		unlabelledSignals := 0
		seenSignal := map[string]bool{}
		dupCases, dupSignals := 0, 0

		nCases := next(12)
		for i := 0; i < nCases; i++ {
			mod := modules[next(len(modules))]
			subj := fmt.Sprintf("/s%d", next(6))
			expected := ExpectedQuiet
			if next(2) == 0 {
				expected = ExpectedSignal
			}
			c := Case{ID: fmt.Sprintf("c%d-%d", trial, i),
				Module: mod, Subject: subj, Expected: expected}
			k := key{mod, subj}
			if prev, ok := labelled[k]; ok {
				if prev != expected {
					continue // conflict: covered elsewhere
				}
				dupCases++
			} else {
				labelled[k] = expected
			}
			cases = append(cases, c)
		}
		nSignals := next(14)
		for i := 0; i < nSignals; i++ {
			mod := modules[next(len(modules))]
			subj := fmt.Sprintf("/s%d", next(8)) // /s6,/s7 unlabelled
			verdict := fmt.Sprintf("v%d", next(3))
			loud := next(2) == 0
			signals = append(signals, Signal{Module: mod,
				Subject: subj, Verdict: verdict, Loud: boolPtr(loud)})
			identity := fmt.Sprintf("%s|%s|%s|%v", mod, subj, verdict, loud)
			if seenSignal[identity] {
				dupSignals++
				continue
			}
			seenSignal[identity] = true
			k := key{mod, subj}
			observed[k] = true
			if _, ok := labelled[k]; !ok {
				unlabelledSignals++
			}
		}

		report, err := Analyze(cases, signals)
		if err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}
		var tp, fp, fn, tn int
		for k, expected := range labelled {
			switch {
			case expected == ExpectedSignal && observed[k]:
				tp++
			case expected == ExpectedSignal:
				fn++
			case observed[k]:
				fp++
			default:
				tn++
			}
		}
		m := report.Overall
		if m.TruePositives != tp || m.FalsePositives != fp ||
			m.FalseNegatives != fn || m.TrueNegatives != tn {
			t.Fatalf("trial %d: matrix %d/%d/%d/%d, oracle %d/%d/%d/%d",
				trial, m.TruePositives, m.FalsePositives,
				m.FalseNegatives, m.TrueNegatives, tp, fp, fn, tn)
		}
		if tp+fn+fp+tn != len(labelled) {
			t.Fatalf("trial %d: matrix total != distinct labelled keys", trial)
		}
		if len(report.FalsePositives) != fp ||
			len(report.FalseNegatives) != fn ||
			len(report.Unlabelled) != unlabelledSignals {
			t.Fatalf("trial %d: entry counts FP=%d FN=%d unlabelled=%d, want %d/%d/%d",
				trial, len(report.FalsePositives),
				len(report.FalseNegatives), len(report.Unlabelled),
				fp, fn, unlabelledSignals)
		}
		if report.DuplicateCases != dupCases ||
			report.DuplicateSignals != dupSignals {
			t.Fatalf("trial %d: duplicates %d/%d, want %d/%d",
				trial, report.DuplicateCases, report.DuplicateSignals,
				dupCases, dupSignals)
		}
		h19CheckScores(t, "overall", m)
		// Per-module matrices sum to the overall matrix,
		// are sorted, and each keeps the score invariants.
		var sum Metrics
		for i, mod := range report.Modules {
			if i > 0 && report.Modules[i-1].Module >= mod.Module {
				t.Fatalf("trial %d: modules not strictly sorted: %+v",
					trial, report.Modules)
			}
			sum.TruePositives += mod.Metrics.TruePositives
			sum.FalsePositives += mod.Metrics.FalsePositives
			sum.FalseNegatives += mod.Metrics.FalseNegatives
			sum.TrueNegatives += mod.Metrics.TrueNegatives
			h19CheckScores(t, mod.Module, mod.Metrics)
		}
		if sum.TruePositives != tp || sum.FalsePositives != fp ||
			sum.FalseNegatives != fn || sum.TrueNegatives != tn {
			t.Fatalf("trial %d: module sums %+v != overall %+v",
				trial, sum, m)
		}
	}
}

func TestH19ExactFractionScores(t *testing.T) {
	// TP=2 FP=1 FN=3 TN=4: precision 2/3, recall 2/5,
	// F1 exactly 1/2. Non-terminating fractions must
	// not be rounded, truncated or swapped.
	var cases []Case
	var signals []Signal
	add := func(id, expected string, signal bool) {
		cases = append(cases, Case{ID: id, Module: "m",
			Subject: "/" + id, Expected: expected})
		if signal {
			signals = append(signals, Signal{Module: "m",
				Subject: "/" + id, Verdict: "v", Loud: boolPtr(true)})
		}
	}
	add("tp1", ExpectedSignal, true)
	add("tp2", ExpectedSignal, true)
	add("fp1", ExpectedQuiet, true)
	add("fn1", ExpectedSignal, false)
	add("fn2", ExpectedSignal, false)
	add("fn3", ExpectedSignal, false)
	for _, id := range []string{"tn1", "tn2", "tn3", "tn4"} {
		add(id, ExpectedQuiet, false)
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	h19Score(t, "precision", report.Overall.Precision, 2.0/3.0)
	h19Score(t, "recall", report.Overall.Recall, 2.0/5.0)
	h19Score(t, "f1", report.Overall.F1, 0.5)
	if report.Overall.HighNoise {
		t.Fatal("FP=1 TP=2 must not be high noise")
	}
}

func TestH19PerModuleHighNoiseAggregation(t *testing.T) {
	// One noisy module must not brand the whole run,
	// and the noisy module must still flag itself.
	cases := []Case{
		{ID: "n1", Module: "noisy", Subject: "/a", Expected: ExpectedQuiet},
		{ID: "n2", Module: "noisy", Subject: "/b", Expected: ExpectedQuiet},
		{ID: "n3", Module: "noisy", Subject: "/c", Expected: ExpectedSignal},
	}
	signals := []Signal{
		{Module: "noisy", Subject: "/a", Verdict: "v", Loud: boolPtr(true)},
		{Module: "noisy", Subject: "/b", Verdict: "v", Loud: boolPtr(true)},
		{Module: "noisy", Subject: "/c", Verdict: "v", Loud: boolPtr(true)},
	}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("clean%d", i)
		cases = append(cases, Case{ID: id, Module: "clean",
			Subject: "/" + id, Expected: ExpectedSignal})
		signals = append(signals, Signal{Module: "clean",
			Subject: "/" + id, Verdict: "v", Loud: boolPtr(true)})
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.HighNoise {
		t.Fatalf("overall FP=2 TP=11 must not be high noise: %+v", report.Overall)
	}
	byModule := map[string]Metrics{}
	for _, mod := range report.Modules {
		byModule[mod.Module] = mod.Metrics
	}
	if !byModule["noisy"].HighNoise {
		t.Fatal("noisy module FP=2 TP=1 must be high noise")
	}
	if byModule["clean"].HighNoise {
		t.Fatal("clean module must not be high noise")
	}
	// Boundary: FP == TP is not high noise, per module
	// and overall.
	edge, err := Analyze(
		[]Case{
			{ID: "e1", Module: "m", Subject: "/a", Expected: ExpectedSignal},
			{ID: "e2", Module: "m", Subject: "/b", Expected: ExpectedQuiet},
		},
		[]Signal{
			{Module: "m", Subject: "/a", Verdict: "v", Loud: boolPtr(true)},
			{Module: "m", Subject: "/b", Verdict: "v", Loud: boolPtr(true)},
		})
	if err != nil {
		t.Fatal(err)
	}
	if edge.Overall.HighNoise || edge.Modules[0].Metrics.HighNoise {
		t.Fatal("FP == TP must not be high noise")
	}
}

// Indeterminate handling, two senses:
//  1. Undefined scores (zero denominator) stay nil in
//     every combination, including one-sided ones where
//     the other score is a defined 0 — F1 must not be
//     manufactured from a single defined input.
//  2. An "inconclusive" verdict is still an observed
//     signal (the signals file carries non-quiet
//     observations only): presence scores TP/FP, and a
//     wrong expected verdict surfaces as a mismatch
//     rather than silently downgrading the count.
//     Loud=false likewise still counts as presence;
//     loudness only distinguishes duplicate signals.
func TestH19IndeterminateHandling(t *testing.T) {
	t.Run("undefined score combinations", func(t *testing.T) {
		for _, tc := range []struct {
			name                  string
			cases                 []Case
			signals               []Signal
			precision, recall, f1 *float64
		}{
			{"fp only: precision 0, recall/F1 undefined",
				[]Case{{ID: "c", Module: "m", Subject: "/a", Expected: ExpectedQuiet}},
				[]Signal{{Module: "m", Subject: "/a", Verdict: "v", Loud: boolPtr(true)}},
				boolFloat(0), nil, nil},
			{"fn only: recall 0, precision/F1 undefined",
				[]Case{{ID: "c", Module: "m", Subject: "/a", Expected: ExpectedSignal}},
				nil, nil, boolFloat(0), nil},
			{"tp+fp, no fn: all defined",
				[]Case{
					{ID: "c1", Module: "m", Subject: "/a", Expected: ExpectedSignal},
					{ID: "c2", Module: "m", Subject: "/b", Expected: ExpectedQuiet},
				},
				[]Signal{
					{Module: "m", Subject: "/a", Verdict: "v", Loud: boolPtr(true)},
					{Module: "m", Subject: "/b", Verdict: "v", Loud: boolPtr(true)},
				},
				boolFloat(0.5), boolFloat(1), boolFloat(2.0 / 3.0)},
			{"tp+fn, no fp: all defined",
				[]Case{
					{ID: "c1", Module: "m", Subject: "/a", Expected: ExpectedSignal},
					{ID: "c2", Module: "m", Subject: "/b", Expected: ExpectedSignal},
				},
				[]Signal{{Module: "m", Subject: "/a", Verdict: "v", Loud: boolPtr(true)}},
				boolFloat(1), boolFloat(0.5), boolFloat(2.0 / 3.0)},
			{"zero tp with fp and fn: F1 defined 0",
				[]Case{
					{ID: "c1", Module: "m", Subject: "/a", Expected: ExpectedSignal},
					{ID: "c2", Module: "m", Subject: "/b", Expected: ExpectedQuiet},
				},
				[]Signal{{Module: "m", Subject: "/b", Verdict: "v", Loud: boolPtr(true)}},
				boolFloat(0), boolFloat(0), boolFloat(0)},
		} {
			report, err := Analyze(tc.cases, tc.signals)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			for label, pair := range map[string][2]*float64{
				"precision": {report.Overall.Precision, tc.precision},
				"recall":    {report.Overall.Recall, tc.recall},
				"f1":        {report.Overall.F1, tc.f1},
			} {
				got, want := pair[0], pair[1]
				if (got == nil) != (want == nil) {
					t.Fatalf("%s %s: got %v, want %v", tc.name, label, got, want)
				}
				if got != nil {
					h19Score(t, tc.name+" "+label, got, *want)
				}
			}
		}
	})

	t.Run("inconclusive verdict still scores presence", func(t *testing.T) {
		cases := []Case{
			{ID: "i1", Module: "m", Subject: "/expected-open",
				Expected: ExpectedSignal, ExpectedVerdict: "open"},
			{ID: "i2", Module: "m", Subject: "/expected-inconclusive",
				Expected: ExpectedSignal, ExpectedVerdict: "inconclusive"},
			{ID: "i3", Module: "m", Subject: "/quiet",
				Expected: ExpectedQuiet},
			{ID: "i4", Module: "m", Subject: "/soft",
				Expected: ExpectedSignal},
		}
		signals := []Signal{
			{Module: "m", Subject: "/expected-open", Verdict: "inconclusive", Loud: boolPtr(true)},
			{Module: "m", Subject: "/expected-inconclusive", Verdict: "inconclusive", Loud: boolPtr(true)},
			{Module: "m", Subject: "/quiet", Verdict: "inconclusive", Loud: boolPtr(true)},
			{Module: "m", Subject: "/soft", Verdict: "open", Loud: boolPtr(false)},
		}
		report, err := Analyze(cases, signals)
		if err != nil {
			t.Fatal(err)
		}
		m := report.Overall
		if m.TruePositives != 3 || m.FalsePositives != 1 ||
			m.FalseNegatives != 0 || m.TrueNegatives != 0 {
			t.Fatalf("matrix = %+v, want TP=3 FP=1", m)
		}
		// Only i1 mismatches: inconclusive is not the
		// expected verdict there, and is exactly right
		// for i2. The quiet case is an FP, not a
		// mismatch.
		if len(report.VerdictMismatches) != 1 ||
			report.VerdictMismatches[0].CaseID != "i1" ||
			report.VerdictMismatches[0].Verdict != "inconclusive" {
			t.Fatalf("mismatches = %+v, want only i1", report.VerdictMismatches)
		}
	})
}

func boolFloat(v float64) *float64 { return &v }

// A numeric secret planted in schema_version must not
// be echoed back in the parse error: errors get logged,
// and the sanitiser already treats echoed numbers in
// type errors as a leak.
func TestH19SchemaVersionErrorNeverEchoesNumber(t *testing.T) {
	const secret = "987654321"
	for name, parse := range map[string]func([]byte) error{
		"truth": func(b []byte) error { _, err := ParseTruth(b); return err },
		"signals": func(b []byte) error {
			_, err := ParseSignals(b)
			return err
		},
	} {
		field := "cases"
		if name == "signals" {
			field = "signals"
		}
		err := parse([]byte(`{"schema_version":` + secret +
			`,"` + field + `":[]}`))
		if err == nil {
			t.Fatalf("%s: unsupported version must be rejected", name)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: schema_version value echoed in error: %v", name, err)
		}
	}
}

// Go's JSON decoder folds the long s (ſ) onto s when
// matching field names, so "caſes" binds to the same
// field as "cases": a duplicate pair a reviewer reads
// as two different keys would silently last-win. The
// duplicate-key guard must fold ſ too.
func TestH19ParseRejectsLongSDuplicateKeys(t *testing.T) {
	rejected := []string{
		`{"schema_version":1,"cases":[],"caſes":[{"id":"c1","module":"m","subject":"/x","expected":"signal"}]}`,
		`{"ſchema_version":2,"schema_version":1,"cases":[]}`,
		`{"schema_version":1,"cases":[{"id":"c1","module":"m","subject":"/x","expected":"quiet","expected_verdict":"v","note":"n","caſes":1}]}`,
	}
	for _, data := range rejected {
		if _, err := ParseTruth([]byte(data)); err == nil {
			t.Errorf("ParseTruth(%s) must reject folded duplicate keys", data)
		}
	}
	if _, err := ParseSignals([]byte(
		`{"schema_version":1,"signals":[],"ſignals":[{"module":"m","verdict":"v","subject":"/x","loud":true}]}`)); err == nil {
		t.Error("ParseSignals must reject long-s duplicate signals key")
	}
	// A lone long-s key is still just an unknown field
	// (or folded match) — either way it must not parse
	// as a clean empty file that hides its payload.
	if cases, err := ParseTruth([]byte(
		`{"schema_version":1,"caſes":[{"id":"c1","module":"m","subject":"/x","expected":"signal"}]}`)); err == nil && len(cases) == 0 {
		t.Fatal("long-s cases payload silently dropped")
	}
}

// Operator text that the report does not surface must
// not leak into it through any field: notes on TP/TN
// cases, the expected verdict of a quiet case, notes
// of non-canonical duplicates, and verdicts of matched
// TP signals stay out. (FP/FN notes and mismatch
// details surface by design and are not checked here.)
func TestH19ReportDoesNotLeakNonSurfacedText(t *testing.T) {
	const secret = "SECRETTOKEN123"
	cases := []Case{
		{ID: "t1", Module: "m", Subject: "/tp", Expected: ExpectedSignal,
			ExpectedVerdict: "open", Note: secret + "-tp-note"},
		{ID: "t2", Module: "m", Subject: "/tn", Expected: ExpectedQuiet,
			Note: secret + "-tn-note"},
		{ID: "t3", Module: "m", Subject: "/fp", Expected: ExpectedQuiet,
			ExpectedVerdict: secret + "-quiet-verdict"},
		// Duplicate of /tn under a larger id: its note
		// must not replace or join the canonical entry.
		{ID: "t9", Module: "m", Subject: "/tn", Expected: ExpectedQuiet,
			Note: secret + "-dup-note"},
	}
	signals := []Signal{
		{Module: "m", Subject: "/tp", Verdict: "open", Loud: boolPtr(true)},
		{Module: "m", Subject: "/fp", Verdict: "noise", Loud: boolPtr(true)},
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.TruePositives != 1 ||
		report.Overall.TrueNegatives != 1 ||
		report.Overall.FalsePositives != 1 ||
		report.DuplicateCases != 1 {
		t.Fatalf("fixture scored wrong: %+v dup=%d",
			report.Overall, report.DuplicateCases)
	}
	if dump := fmt.Sprintf("%+v", report); strings.Contains(dump, secret) {
		t.Fatalf("non-surfaced operator text leaked into report: %s", dump)
	}
}

// Analyze must not mutate inputs through the shared
// Loud pointer, and later caller mutation of that
// pointer must not retro-change a finished report.
func TestH19LoudPointerAliasing(t *testing.T) {
	loud := true
	signals := []Signal{{Module: "m", Subject: "/x",
		Verdict: "v", Loud: &loud}}
	report, err := Analyze(nil, signals)
	if err != nil {
		t.Fatal(err)
	}
	if !loud {
		t.Fatal("Analyze mutated the caller's Loud value")
	}
	loud = false
	if len(report.Unlabelled) != 1 ||
		report.Unlabelled[0].Verdict != "v" {
		t.Fatalf("report changed after caller mutation: %+v", report.Unlabelled)
	}
	// Re-scoring with the flipped pointer is a fresh,
	// consistent result (still one unlabelled signal).
	again, err := Analyze(nil, signals)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Unlabelled) != 1 || again.DuplicateSignals != 0 {
		t.Fatalf("re-score wrong: %+v", again)
	}
}
