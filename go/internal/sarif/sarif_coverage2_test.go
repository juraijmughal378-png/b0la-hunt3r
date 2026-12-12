package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The sort
// comparator's fingerprint branch only runs when two
// results share one RuleID — the existing fixtures all
// had distinct rule IDs, so fingerprintOf sat at 0%.
// These tests pin the same-rule ordering (deterministic,
// by fingerprint) and the file writers end to end.
func TestBuildLogSameRuleOrdersByFingerprint(t *testing.T) {
	// Two policy_violation verdicts on different objects:
	// same RuleID, different fingerprints.
	flagged := []FlaggedVerdict{
		{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "44",
				Expected: "denied", Verdict: "policy_violation",
				Detail: "expected denied but the object's content was returned with status 200",
			},
			Method: "GET", URL: "http://127.0.0.1:8888/community/api/v2/community/posts/44", Status: 200,
		},
		{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "42",
				Expected: "denied", Verdict: "policy_violation",
				Detail: "expected denied but the object's content was returned with status 200",
			},
			Method: "GET", URL: "http://127.0.0.1:8888/community/api/v2/community/posts/42", Status: 200,
		},
	}
	first := BuildLog(flagged, nil)
	second := BuildLog(flagged, nil)
	if len(first.Runs[0].Results) != 2 || len(second.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 results each, got %d / %d",
			len(first.Runs[0].Results), len(second.Runs[0].Results))
	}
	// Deterministic: two builds give the same order.
	for i := range first.Runs[0].Results {
		if first.Runs[0].Results[i].Fingerprints["b0la/v1"] != second.Runs[0].Results[i].Fingerprints["b0la/v1"] {
			t.Fatalf("same-rule ordering is not deterministic at index %d", i)
		}
	}
	// And the order is fingerprint-sorted, not input order:
	// the input lists object 44 first, so a stable order
	// that is not input order proves the comparator ran.
	if first.Runs[0].Results[0].Fingerprints["b0la/v1"] > first.Runs[0].Results[1].Fingerprints["b0la/v1"] {
		t.Fatalf("results are not fingerprint-sorted")
	}
}

func TestBuildSignalLogSameRuleOrdersByFingerprint(t *testing.T) {
	inputs := []SignalInput{
		{Module: "pageable", Verdict: "pageable_large_page_served", Subject: "GET /api/v1/orders", Detail: "largest limit requested was 5000 records, served 2xx", Loud: true},
		{Module: "pageable", Verdict: "pageable_large_page_served", Subject: "GET /api/v1/items", Detail: "largest limit requested was 2000 records, served 2xx", Loud: true},
	}
	first := BuildSignalLog(inputs)
	second := BuildSignalLog(inputs)
	if len(first.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(first.Runs[0].Results))
	}
	for i := range first.Runs[0].Results {
		if first.Runs[0].Results[i].Fingerprints["b0la/v1"] != second.Runs[0].Results[i].Fingerprints["b0la/v1"] {
			t.Fatalf("signal-log ordering is not deterministic at index %d", i)
		}
	}
	if first.Runs[0].Results[0].Fingerprints["b0la/v1"] > first.Runs[0].Results[1].Fingerprints["b0la/v1"] {
		t.Fatalf("signal results are not fingerprint-sorted")
	}
	// Loud signals map to "warning", never "error".
	if first.Runs[0].Results[0].Level != "warning" {
		t.Fatalf("loud signal level = %q, want warning", first.Runs[0].Results[0].Level)
	}
}

func TestWriteSignalLogRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signals.sarif")
	inputs := []SignalInput{
		{Module: "piileak", Verdict: "piileak_secret_field", Subject: "GET /api/v1/users/{id}", Detail: "served responses carry a secret field", Remediation: "strip sensitive fields", Loud: true},
		{Module: "searchfilter", Verdict: "searchfilter_endpoint", Subject: "GET /api/v1/products/search", Detail: "search-shaped endpoint served", Loud: false},
	}
	if err := WriteSignalLog(path, inputs); err != nil {
		t.Fatalf("WriteSignalLog: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("written SARIF is not valid JSON: %v", err)
	}
	if generic["version"] != "2.1.0" {
		t.Fatalf("version = %v, want 2.1.0", generic["version"])
	}
	runs, ok := generic["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("runs = %v", generic["runs"])
	}
	results, ok := runs[0].(map[string]any)["results"].([]any)
	if !ok || len(results) != 2 {
		t.Fatalf("results = %v", runs[0])
	}
}

func TestWriteLogRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log.sarif")
	if err := WriteLog(path, flaggedFixture(), exposureFixture()); err != nil {
		t.Fatalf("WriteLog: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("written SARIF is not valid JSON: %v", err)
	}
	runs := generic["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4 (2 verdicts + 2 exposures)", len(results))
	}
}

// Write errors surface instead of being swallowed
// (2026-12-12 extra hardening).
func TestWriteLogErrors(t *testing.T) {
	dir := t.TempDir()
	if err := WriteLog(dir, nil, nil); err == nil {
		t.Fatal("WriteLog to a directory succeeded")
	}
	if err := WriteSignalLog(dir, nil); err == nil {
		t.Fatal("WriteSignalLog to a directory succeeded")
	}
}
