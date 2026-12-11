package calibrate

import (
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were sortEntries' tiebreaks,
// finishMetrics' precision+recall==0 path (F1 = 0.0),
// normaliseSignal's missing-loud error,
// normaliseCase's invalid-expected error, and
// decodeStrict's trailing-value error.
//
// Note: sortEntries' CaseID/Verdict tiebreaks cannot
// be reached through Analyze — two observed signals on
// one module+subject with different verdicts are a
// hard "conflicting observed signals" error by design.
// So the tiebreaks are tested by calling sortEntries
// directly (same-package test).
func TestSortEntriesTiebreaks(t *testing.T) {
	entries := []Entry{
		{Module: "pageable", Subject: "GET /api/v1/orders", CaseID: "c2", Verdict: "pageable_deep_offset"},
		{Module: "pageable", Subject: "GET /api/v1/orders", CaseID: "c1", Verdict: "pageable_large_page_served"},
		{Module: "pageable", Subject: "GET /api/v1/items", CaseID: "c9", Verdict: "pageable_deep_offset"},
		{Module: "zombieapi", Subject: "GET /api/v1/old", CaseID: "c3", Verdict: "zombie_deprecated"},
	}
	sortEntries(entries)
	// Module first: zombieapi last.
	if entries[3].Module != "zombieapi" {
		t.Fatalf("module order wrong: %+v", entries)
	}
	// Then subject: /items before /orders.
	if entries[0].Subject != "GET /api/v1/items" {
		t.Fatalf("subject order wrong: %+v", entries)
	}
	// Then case id within one module+subject: c1 before c2.
	if entries[1].CaseID != "c1" || entries[2].CaseID != "c2" {
		t.Fatalf("case-id tiebreak wrong: %+v", entries)
	}
}

func TestSortEntriesVerdictTiebreak(t *testing.T) {
	entries := []Entry{
		{Module: "searchfilter", Subject: "GET /api/v1/products/search", Verdict: "searchfilter_wildcard"},
		{Module: "searchfilter", Subject: "GET /api/v1/products/search", Verdict: "searchfilter_endpoint"},
	}
	sortEntries(entries)
	if entries[0].Verdict != "searchfilter_endpoint" || entries[1].Verdict != "searchfilter_wildcard" {
		t.Fatalf("verdict tiebreak wrong: %+v", entries)
	}
}

func TestAnalyzeUnlabelledSortedByModule(t *testing.T) {
	// Two unlabelled signals in different modules:
	// the Unlabelled list must come back sorted.
	loud := true
	signals := []Signal{
		{Module: "zombieapi", Verdict: "zombie_deprecated", Subject: "GET /api/v1/old", Loud: &loud},
		{Module: "pageable", Verdict: "pageable_deep_offset", Subject: "GET /api/v1/orders", Loud: &loud},
	}
	report, err := Analyze(nil, signals)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(report.Unlabelled) != 2 {
		t.Fatalf("unlabelled = %d", len(report.Unlabelled))
	}
	if report.Unlabelled[0].Module != "pageable" || report.Unlabelled[1].Module != "zombieapi" {
		t.Fatalf("unlabelled order = %+v", report.Unlabelled)
	}
}

func TestFinishMetricsZeroPrecisionRecall(t *testing.T) {
	// TP 0, FP 1, FN 1: precision 0, recall 0, F1 0.0
	// (not n/a — the denominators are non-zero). The FP
	// needs a quiet-expected case that HAS a signal; a
	// signal with no case at all is unlabelled, not FP.
	cases := []Case{
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
		{ID: "c2", Module: "zombieapi", Subject: "GET /api/v1/old", Expected: ExpectedQuiet},
	}
	loud := true
	signals := []Signal{
		{Module: "zombieapi", Verdict: "zombie_deprecated", Subject: "GET /api/v1/old", Loud: &loud},
	}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	m := report.Overall
	if m.TruePositives != 0 || m.FalsePositives != 1 || m.FalseNegatives != 1 {
		t.Fatalf("metrics = %+v", m)
	}
	if m.Precision == nil || *m.Precision != 0 {
		t.Fatalf("precision = %v, want 0", m.Precision)
	}
	if m.Recall == nil || *m.Recall != 0 {
		t.Fatalf("recall = %v, want 0", m.Recall)
	}
	if m.F1 == nil || *m.F1 != 0 {
		t.Fatalf("F1 = %v, want 0.0 (not n/a)", m.F1)
	}
	if !m.HighNoise {
		t.Fatalf("HighNoise must be true when FP > TP")
	}
}

func TestNormaliseSignalMissingLoud(t *testing.T) {
	_, err := Analyze(nil, []Signal{
		{Module: "pageable", Verdict: "pageable_deep_offset", Subject: "GET /api/v1/orders"},
	})
	if err == nil {
		t.Fatalf("signal without loud must be rejected")
	}
}

func TestNormaliseCaseInvalidExpected(t *testing.T) {
	_, err := Analyze([]Case{
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: "maybe"},
	}, nil)
	if err == nil {
		t.Fatalf("case with invalid expected must be rejected")
	}
}

func TestDecodeStrictTrailingValue(t *testing.T) {
	_, err := ParseTruth([]byte(`{"schema_version": 1, "cases": []} {"schema_version": 1}`))
	if err == nil {
		t.Fatalf("trailing JSON value must be rejected")
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were decodeStrict's trailing
// garbage error, normaliseCase's and normaliseSignal's
// missing-field errors, and Analyze's identical
// duplicate-case count.
func TestDecodeStrictTrailingGarbage(t *testing.T) {
	_, err := ParseTruth([]byte(`{"schema_version": 1, "cases": []} garbage`))
	if err == nil {
		t.Fatalf("trailing garbage must be rejected")
	}
}

func TestNormaliseMissingFields(t *testing.T) {
	if _, err := Analyze([]Case{{Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal}}, nil); err == nil {
		t.Fatalf("case without an id must be rejected")
	}
	if _, err := Analyze([]Case{{ID: "c1", Subject: "GET /api/v1/orders", Expected: ExpectedSignal}}, nil); err == nil {
		t.Fatalf("case without a module must be rejected")
	}
	if _, err := Analyze([]Case{{ID: "c1", Module: "pageable", Expected: ExpectedSignal}}, nil); err == nil {
		t.Fatalf("case without a subject must be rejected")
	}
	if _, err := Analyze(nil, []Signal{{Verdict: "pageable_large_page_served", Subject: "GET /api/v1/orders", Loud: boolPtr(true)}}); err == nil {
		t.Fatalf("signal without a module must be rejected")
	}
	if _, err := Analyze(nil, []Signal{{Module: "pageable", Subject: "GET /api/v1/orders", Loud: boolPtr(true)}}); err == nil {
		t.Fatalf("signal without a verdict must be rejected")
	}
}

func TestDuplicateIdenticalCasesCounted(t *testing.T) {
	report, err := Analyze([]Case{
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.DuplicateCases != 1 {
		t.Fatalf("DuplicateCases = %d, want 1", report.DuplicateCases)
	}
	// The same id with different content is a hard error.
	if _, err := Analyze([]Case{
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedQuiet},
	}, nil); err == nil {
		t.Fatalf("reused id with different content must be rejected")
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branch was Analyze's identical-duplicate
// case: the same id with byte-identical content
// counts once and increments DuplicateCases.
func TestAnalyzeDuplicateCaseIdentical(t *testing.T) {
	c := Case{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal}
	report, err := Analyze([]Case{c, c}, nil)
	if err != nil {
		t.Fatalf("identical duplicates must not error: %v", err)
	}
	if report.DuplicateCases != 1 {
		t.Fatalf("DuplicateCases = %d, want 1", report.DuplicateCases)
	}
	// The same module+subject under a different id
	// with the same expectation is also a duplicate.
	report, err = Analyze([]Case{
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
		{ID: "c2", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
	}, nil)
	if err != nil {
		t.Fatalf("same-key duplicates must not error: %v", err)
	}
	if report.DuplicateCases != 1 {
		t.Fatalf("DuplicateCases = %d, want 1", report.DuplicateCases)
	}
	// The same key with a different expectation is a
	// hard conflict.
	if _, err := Analyze([]Case{
		{ID: "c1", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedSignal},
		{ID: "c2", Module: "pageable", Subject: "GET /api/v1/orders", Expected: ExpectedQuiet},
	}, nil); err == nil {
		t.Fatalf("conflicting ground truth must be rejected")
	}
}
