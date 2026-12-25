package calibrate

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Wave 63 hardening: operator text must never leak into
// errors, ambiguous/encoded spellings must not manufacture
// matches, duplicate handling must be order-independent,
// and same-key signal dedup must not be quadratic.

func TestWave63ErrorsNeverEchoOperatorText(t *testing.T) {
	const secret = "SECRETTOKEN123"
	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", name)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: secret echoed in error: %v", name, err)
		}
	}
	// Secret riding in the module name.
	_, err := Analyze(nil, []Signal{{Module: secret, Subject: "/x", Verdict: "v"}})
	check("missing loud", err)
	_, err = Analyze([]Case{
		{ID: "c1", Module: secret, Subject: "/x", Expected: ExpectedSignal},
		{ID: "c2", Module: secret, Subject: "/x", Expected: ExpectedQuiet},
	}, nil)
	check("conflicting truth", err)
	// Secret as an unknown JSON field name: Go's decoder
	// echoes it verbatim unless sanitised.
	_, err = ParseTruth([]byte(`{"schema_version":1,"cases":[],"` + secret + `":1}`))
	check("unknown field", err)
	_, err = ParseSignals([]byte(`{"schema_version":1,"signals":[{"module":"m","verdict":"v","subject":"/x","loud":true,"` + secret + `":1}]}`))
	check("unknown nested field", err)
	// Overflow numbers are echoed by type errors.
	_, err = ParseTruth([]byte(`{"schema_version":99999999999999999999,"cases":[]}`))
	check("overflow version", err)
	if err != nil && strings.Contains(err.Error(), "99999999999999999999") {
		t.Fatalf("overflow value echoed: %v", err)
	}
	// Duplicate-key errors must not echo the key.
	_, err = ParseTruth([]byte(`{"schema_version":1,"` + secret + `":1,"` + secret + `":2,"cases":[]}`))
	check("duplicate key", err)
}

func TestWave63ParseRejectsDuplicateAndFoldedKeys(t *testing.T) {
	rejected := []string{
		// Last-wins would flip the reviewed label.
		`{"schema_version":1,"cases":[{"id":"c1","module":"m","subject":"/x","expected":"quiet","expected":"signal"}]}`,
		`{"schema_version":2,"schema_version":1,"cases":[]}`,
		// Case-folded duplicates: Go matches field names
		// case-insensitively, so id+ID is ambiguous.
		`{"schema_version":1,"cases":[{"id":"first","ID":"second","module":"m","subject":"/x","expected":"signal"}]}`,
		`{"schema_version":1,"cases":[],"Cases":[]}`,
	}
	for _, data := range rejected {
		if _, err := ParseTruth([]byte(data)); err == nil {
			t.Errorf("ParseTruth(%s) must reject duplicate keys", data)
		}
	}
	if _, err := ParseSignals([]byte(
		`{"schema_version":1,"signals":[{"module":"m","verdict":"v","subject":"/x","loud":false,"loud":true}]}`)); err == nil {
		t.Error("ParseSignals must reject duplicate loud keys")
	}
	// A clean file still parses, and deeply nested input
	// is rejected rather than crashing the scanner.
	if _, err := ParseTruth([]byte(`{"schema_version":1,"cases":[]}`)); err != nil {
		t.Fatalf("clean truth rejected: %v", err)
	}
	deep := strings.Repeat("[", 20000) + strings.Repeat("]", 20000)
	if _, err := ParseTruth([]byte(deep)); err == nil {
		t.Error("deeply nested JSON must be rejected")
	}
	if _, err := ParseTruth(nil); err == nil {
		t.Error("empty input must be rejected")
	}
}

func TestWave63EncodedLookalikesNeverMatch(t *testing.T) {
	// A lone-surrogate escape collapses to U+FFFD in Go;
	// it must not match a literal replacement character
	// (previously this manufactured a false positive).
	// Lane V 2026-12-25: Parse now validates entries, so
	// rejection may land at parse time instead of
	// Analyze. Either stage must reject; never match.
	cases, err := ParseTruth([]byte(
		`{"schema_version":1,"cases":[{"id":"c1","module":"m","subject":"\ud800","expected":"quiet"}]}`))
	if err == nil {
		signals, serr := ParseSignals([]byte(
			"{\"schema_version\":1,\"signals\":[{\"module\":\"m\",\"verdict\":\"v\",\"subject\":\"�\",\"loud\":true}]}"))
		if serr == nil {
			if _, aerr := Analyze(cases, signals); aerr == nil {
				t.Fatal("replacement-character identities must be rejected, not matched")
			}
		}
	}
	// Raw invalid UTF-8 is rejected at parse time instead
	// of being rewritten to U+FFFD.
	if _, err := ParseTruth([]byte(
		"{\"schema_version\":1,\"cases\":[{\"id\":\"c1\",\"module\":\"m\",\"subject\":\"/\xff\",\"expected\":\"quiet\"}]}")); err == nil {
		t.Fatal("invalid UTF-8 must be rejected")
	}
	// Control, zero-width, bidi and NBSP lookalikes in
	// identities are rejected (log forging / spoofing).
	for _, subject := range []string{"/x\ny", "/x\x00y", "/x\u200by", "/x\u202ey", "GET\u00a0/x", "/x\ty"} {
		if _, err := Analyze([]Case{
			{ID: "c1", Module: "m", Subject: subject, Expected: ExpectedQuiet},
		}, nil); err == nil {
			t.Errorf("subject %q must be rejected", subject)
		}
		if _, err := Analyze(nil, []Signal{
			{Module: "m", Subject: subject, Verdict: "v", Loud: boolPtr(true)},
		}); err == nil {
			t.Errorf("signal subject %q must be rejected", subject)
		}
	}
	// Label lookalikes stay rejected; only exact
	// signal/quiet (after trimming) score.
	for _, expected := range []string{"Signal", "SIGNAL", "ｓignal", "signal\u200b", "signa1"} {
		if _, err := Analyze([]Case{
			{ID: "c1", Module: "m", Subject: "/x", Expected: expected},
		}, nil); err == nil {
			t.Errorf("expected %q must be rejected", expected)
		}
	}
	// Percent-encoded and case-variant subjects are
	// distinct identities: FN + unlabelled, never a
	// manufactured TP/FP.
	report, err := Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/admin/users", Expected: ExpectedQuiet}},
		[]Signal{{Module: "m", Subject: "/admin%2Fusers", Verdict: "v", Loud: boolPtr(true)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.FalsePositives != 0 || report.Overall.TrueNegatives != 1 ||
		len(report.Unlabelled) != 1 {
		t.Fatalf("encoded lookalike must not match: %+v", report.Overall)
	}
}

func TestWave63DuplicateCaseDeterministicReversed(t *testing.T) {
	// Same module+subject+expectation under two ids with
	// different notes: the representative (smallest id)
	// must not depend on input order.
	cases := []Case{
		{ID: "c2", Module: "m", Subject: "/x", Expected: ExpectedQuiet, Note: "note-two"},
		{ID: "c1", Module: "m", Subject: "/x", Expected: ExpectedQuiet, Note: "note-one"},
		{ID: "c3", Module: "m", Subject: "/x", Expected: ExpectedQuiet, Note: "note-three"},
	}
	signals := []Signal{
		{Module: "m", Subject: "/x", Verdict: "v", Loud: boolPtr(true)},
		{Module: "m", Subject: "/x", Verdict: "v", Loud: boolPtr(false)},
	}
	forward, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	reversedCases := []Case{cases[2], cases[1], cases[0]}
	reversedSignals := []Signal{signals[1], signals[0]}
	reversed, err := Analyze(reversedCases, reversedSignals)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(forward, reversed) {
		t.Fatalf("reversed duplicates differ:\nforward %+v\nreversed %+v", forward, reversed)
	}
	if len(forward.FalsePositives) != 1 || forward.FalsePositives[0].CaseID != "c1" ||
		forward.FalsePositives[0].Detail != "note-one" || forward.DuplicateCases != 2 {
		t.Fatalf("canonical representative wrong: %+v dup=%d",
			forward.FalsePositives, forward.DuplicateCases)
	}
}

func TestWave63HugeSameKeySignalsNotQuadratic(t *testing.T) {
	const n = 50000
	signals := make([]Signal, 0, 2*n)
	for i := 0; i < n; i++ {
		s := Signal{Module: "m", Subject: "/x",
			Verdict: fmt.Sprintf("v%06d", i), Loud: boolPtr(true)}
		signals = append(signals, s, s) // exact duplicate too
	}
	start := time.Now()
	report, err := Analyze(nil, signals)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Unlabelled) != n || report.DuplicateSignals != n {
		t.Fatalf("unlabelled=%d duplicates=%d, want %d each",
			len(report.Unlabelled), report.DuplicateSignals, n)
	}
	// The old linear-scan dedup needed ~5s+ here; the
	// set-based dedup is well under a second. Generous
	// bound so loaded CI does not flake.
	if elapsed > 5*time.Second {
		t.Fatalf("same-key dedup too slow (quadratic?): %v", elapsed)
	}
}

func TestWave63MetricsExtremeCountsNoOverflow(t *testing.T) {
	// Counts this large cannot arise from real slices,
	// but finishMetrics must never overflow into a
	// negative denominator, NaN or Inf.
	m := Metrics{
		TruePositives:  math.MaxInt / 2,
		FalsePositives: math.MaxInt / 2,
		FalseNegatives: math.MaxInt / 2,
	}
	finishMetrics(&m)
	for name, score := range map[string]*float64{
		"precision": m.Precision, "recall": m.Recall, "f1": m.F1,
	} {
		if score == nil || math.IsNaN(*score) || math.IsInf(*score, 0) ||
			math.Abs(*score-0.5) > 1e-9 {
			t.Fatalf("%s = %v, want 0.5", name, score)
		}
	}
	if m.HighNoise {
		t.Fatal("FP == TP must not be high noise")
	}
}
