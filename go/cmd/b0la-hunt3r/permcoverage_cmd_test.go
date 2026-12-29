package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CLI 200 (2026-12-26): perm-coverage accounting over
// the bundled sample plan + partial executed record.
func TestPermCoverageSample(t *testing.T) {
	code, out, _ := runCLI("perm-coverage",
		"../../../examples/perm-coverage-plan.json",
		"../../../examples/perm-coverage-executed.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	for _, want := range []string{
		"permutation coverage",
		"authenticity is not verified",
		"Plan coverage is not app coverage",
		"planned rows: 36  executed rows: 4  untested: 32",
		"confirmed: 1",
		"UNTESTED ROWS (32)",
		"complete: NO",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	// CI gate: partial coverage fails --require-complete.
	code, _, _ = runCLI("perm-coverage", "--require-complete",
		"../../../examples/perm-coverage-plan.json",
		"../../../examples/perm-coverage-executed.json")
	if code != 1 {
		t.Fatalf("require-complete exit = %d, want 1", code)
	}
}

func TestPermCoverageJSONAndComplete(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	exec := filepath.Join(dir, "executed.json")
	if err := os.WriteFile(plan, []byte(`{"notice":"x","rows":[{"id":"r1","method":"GET","path":"/api/notes/{id}","owner":"alice","accessed_as":"bob","relation":"equal_privilege","expectation":"expected_denied","class":"read","object_refs":[],"authz_matrix_kind":"read","priority":10,"tier":"P3"}],"untestable":[],"unknown_privilege":[],"skipped":[],"summary":{"operations":1,"testable_operations":1,"untestable_operations":0,"duplicate_routes":0,"invalid_operations":0,"identities":2,"unknown_privilege_identities":0,"rows":1,"baseline_self_pairs":2,"skipped_pairs":0,"orphan_object_refs":0,"by_class":{"read":1},"by_relation":{},"by_tier":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exec, []byte(`[{"row_id":"r1","verdict":"NOT_CONFIRMED"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI("perm-coverage", "--json", "--require-complete", plan, exec)
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	var rep struct {
		Summary struct {
			Complete        bool    `json:"complete"`
			CoveragePercent float64 `json:"coverage_percent"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if !rep.Summary.Complete || rep.Summary.CoveragePercent != 100 {
		t.Fatalf("summary = %+v", rep.Summary)
	}
}

func TestPermCoverageRefusals(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`[{"row_id":"r1","verdict":"CONFIRMED","token":"hunter2"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("perm-coverage",
		"../../../examples/perm-coverage-plan.json", bad)
	if code != 2 {
		t.Fatalf("credential field exit = %d, want 2", code)
	}
	if strings.Contains(errOut, "hunter2") {
		t.Fatalf("stderr echoes secret: %s", errOut)
	}
	if code, _, _ := runCLI("perm-coverage"); code != 2 {
		t.Fatalf("usage exit = %d, want 2", code)
	}
	if code, _, _ := runCLI("perm-coverage", "--bogus", "a", "b"); code != 2 {
		t.Fatalf("unknown flag exit = %d, want 2", code)
	}
	if code, _, _ := runCLI("perm-coverage", filepath.Join(dir, "missing.json"), bad); code != 2 {
		t.Fatalf("missing plan exit = %d, want 2", code)
	}
}

// client-report --coverage consumes perm-coverage
// --json output and renders the tested-vs-untested
// section with its honesty labels (2026-12-26).
func TestClientReportCoverageSection(t *testing.T) {
	code, covJSON, _ := runCLI("perm-coverage", "--json",
		"../../../examples/perm-coverage-plan.json",
		"../../../examples/perm-coverage-executed.json")
	if code != 0 {
		t.Fatalf("perm-coverage exit = %d", code)
	}
	covPath := filepath.Join(t.TempDir(), "coverage.json")
	if err := os.WriteFile(covPath, []byte(covJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("client-report",
		"--matrix", "../../../examples/client-report-sample-matrix.json",
		"--coverage", covPath,
		"../../../examples/client-report-sample-pack.json")
	if code != 0 {
		t.Fatalf("client-report exit = %d (stderr: %s)", code, errOut)
	}
	for _, want := range []string{
		"## Permutation coverage (tested vs untested)",
		"Planned cross-identity rows: 36",
		"Untested rows: 32",
		"Plan coverage is not app coverage",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report missing %q", want)
		}
	}
	// Hand-edited coverage arithmetic is refused.
	bad := strings.Replace(covJSON, `"untested": 32`, `"untested": 0`, 1)
	if err := os.WriteFile(covPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runCLI("client-report",
		"--matrix", "../../../examples/client-report-sample-matrix.json",
		"--coverage", covPath,
		"../../../examples/client-report-sample-pack.json")
	if code != 2 {
		t.Fatalf("hand-edited coverage exit = %d, want 2", code)
	}
}
