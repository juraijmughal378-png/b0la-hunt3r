package calibrate

import (
	"slices"
	"strings"
	"testing"
)

// FuzzParseAnalyzeNeverEchoesLabels: arbitrary truth/signals
// bytes must never crash the strict parsers or the scorer;
// a successful score keeps its confusion-matrix invariants
// (non-negative counts bounded by the inputs, scores in
// [0,1], modules sorted), and a planted secret riding in a
// case id, subject or expected value never appears in an
// error message (errors name the module at most, never the
// operator's label text).
func FuzzParseAnalyzeNeverEchoesLabels(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"cases":[]}`),
		[]byte(`{"schema_version":1,"signals":[]}`), "label")
	f.Add([]byte(`not json`), []byte(`{`), "")
	f.Add([]byte(`{"schema_version":1,"cases":[{"id":"c1","module":"m","subject":"/x","expected":"signal"}]}`),
		[]byte(`{"schema_version":1,"signals":[{"module":"m","verdict":"v","subject":"/x","loud":true}]}`),
		"quiet")
	f.Fuzz(func(t *testing.T, truthData, signalsData []byte, label string) {
		const secret = "planted-secret-value"
		if len(truthData) > 65536 || len(signalsData) > 65536 || len(label) > 4096 {
			t.Skip("oversized input")
		}
		cases, truthErr := ParseTruth(truthData)
		signals, signalsErr := ParseSignals(signalsData)
		if truthErr == nil && signalsErr == nil {
			if report, err := Analyze(cases, signals); err == nil {
				m := report.Overall
				scored := m.TruePositives + m.FalsePositives +
					m.FalseNegatives + m.TrueNegatives
				if m.TruePositives < 0 || m.FalsePositives < 0 ||
					m.FalseNegatives < 0 || m.TrueNegatives < 0 ||
					scored > len(cases) || len(report.Unlabelled) > len(signals) ||
					report.DuplicateCases < 0 || report.DuplicateSignals < 0 {
					t.Fatalf("counts out of bounds: %+v cases=%d signals=%d",
						m, len(cases), len(signals))
				}
				for _, score := range []*float64{m.Precision, m.Recall, m.F1} {
					if score != nil && (*score < 0 || *score > 1) {
						t.Fatalf("score %v outside [0,1]", *score)
					}
				}
				if m.HighNoise != (m.FalsePositives > m.TruePositives) {
					t.Fatalf("HighNoise inconsistent: %+v", m)
				}
				modules := make([]string, len(report.Modules))
				for i, module := range report.Modules {
					modules[i] = module.Module
				}
				if !slices.IsSorted(modules) {
					t.Fatalf("modules not sorted: %v", modules)
				}
			}
		}
		loud := true
		leakCases := []struct {
			cases   []Case
			signals []Signal
		}{
			// Invalid expected value carrying the secret.
			{cases: []Case{{ID: "c1", Module: "m", Subject: "/x",
				Expected: secret + label}}},
			// Reused id carrying the secret.
			{cases: []Case{
				{ID: secret + label, Module: "m", Subject: "/x", Expected: ExpectedSignal},
				{ID: secret + label, Module: "m", Subject: "/y", Expected: ExpectedSignal},
			}},
			// Conflicting truth on a secret subject.
			{cases: []Case{
				{ID: "c1", Module: "m", Subject: secret + label, Expected: ExpectedSignal},
				{ID: "c2", Module: "m", Subject: secret + label, Expected: ExpectedQuiet},
			}},
			// Conflicting signals on a secret subject.
			{signals: []Signal{
				{Module: "m", Verdict: "v1", Subject: secret + label, Loud: &loud},
				{Module: "m", Verdict: "v2", Subject: secret + label, Loud: &loud},
			}},
			// Missing loud on a secret subject.
			{signals: []Signal{
				{Module: "m", Verdict: "v", Subject: secret + label},
			}},
		}
		for _, leak := range leakCases {
			if _, err := Analyze(leak.cases, leak.signals); err == nil {
				t.Fatalf("expected error for %+v / %+v", leak.cases, leak.signals)
			} else if strings.Contains(err.Error(), secret) {
				t.Fatalf("secret echoed in error: %v", err)
			}
		}
	})
}
