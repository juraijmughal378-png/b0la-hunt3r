package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permdiff"
)

// CLI 201 (2026-12-27): perm-diff over the bundled
// example pair. Baseline 4/36 executed, 1 confirmed;
// current 6/36, still 1 confirmed — but a different row,
// so regressions=1 with confirmed delta 0 (no netting).

func TestPermDiffSample(t *testing.T) {
	code, out, errOut := runCLI("perm-diff",
		"../../../examples/perm-diff-baseline.json",
		"../../../examples/perm-diff-current.json")
	if code != 0 {
		t.Fatalf("exit = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{
		"planned rows: 36 -> 36 (+0)",
		"executed rows: 4 -> 6 (+2)",
		"coverage: 11.1% -> 16.7%",
		"regressions: 1",
		"new confirmed: 1",
		"authenticity is not verified",
		"REGRESSIONS (1)",
		"\033[1m", // colourful bold headings
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestPermDiffGateExitCodes(t *testing.T) {
	base := "../../../examples/perm-diff-baseline.json"
	cur := "../../../examples/perm-diff-current.json"
	if code, _, _ := runCLI("perm-diff", "--fail-on-regression", base, cur); code != 1 {
		t.Errorf("fail-on-regression exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("perm-diff", "--fail-on-new-confirmed", base, cur); code != 1 {
		t.Errorf("fail-on-new-confirmed exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("perm-diff", "--fail-on-new-untested", base, cur); code != 0 {
		t.Errorf("fail-on-new-untested exit = %d, want 0", code)
	}
	if code, _, _ := runCLI("perm-diff", "--min-coverage", "50", base, cur); code != 1 {
		t.Errorf("min-coverage 50 exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("perm-diff", "--min-coverage=10", base, cur); code != 0 {
		t.Errorf("min-coverage=10 exit = %d, want 0", code)
	}
	// Identical pair passes every gate.
	if code, _, _ := runCLI("perm-diff", "--fail-on-regression", base, base); code != 0 {
		t.Errorf("identical gate exit = %d, want 0", code)
	}
}

func TestPermDiffJSON(t *testing.T) {
	code, out, errOut := runCLI("perm-diff", "--json", "--fail-on-regression",
		"../../../examples/perm-diff-baseline.json",
		"../../../examples/perm-diff-current.json")
	if code != 1 {
		t.Fatalf("exit = %d, stderr: %s", code, errOut)
	}
	var d permdiff.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if d.SchemaVersion != 1 || d.Regressions != 1 || d.NewConfirmed != 1 ||
		d.Delta.Confirmed != 0 || !d.Gate.Tripped {
		t.Fatalf("json diff = %+v", d)
	}
	if !strings.Contains(d.Notice, "authenticity is not verified") {
		t.Fatalf("notice = %q", d.Notice)
	}
}

func TestPermDiffRefusals(t *testing.T) {
	dir := t.TempDir()
	good := "../../../examples/perm-diff-baseline.json"
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	edited := filepath.Join(dir, "edited.json")
	if err := os.WriteFile(edited,
		[]byte(strings.Replace(string(raw), `"confirmed": 1`, `"confirmed": 0`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := "sk_" + "live_1234567890abcdef"
	cred := filepath.Join(dir, "cred.json")
	if err := os.WriteFile(cred,
		[]byte(`{"notice":"x","token":"`+secret+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := [][]string{
		{"perm-diff"},
		{"perm-diff", good},
		{"perm-diff", good, good, good},
		{"perm-diff", "--bogus", good, good},
		{"perm-diff", "--min-coverage"},
		{"perm-diff", "--min-coverage", "abc", good, good},
		{"perm-diff", "--min-coverage", "101", good, good},
		{"perm-diff", filepath.Join(dir, "missing.json"), good},
		{"perm-diff", good, filepath.Join(dir, "missing.json")},
		{"perm-diff", edited, good},
		{"perm-diff", good, edited},
		{"perm-diff", cred, good},
	}
	for _, args := range cases {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit = %d, want 2 (out: %s)", args, code, out)
		}
		if strings.Contains(out+errOut, secret) {
			t.Errorf("%v leaked secret", args)
		}
	}
}

func TestPermDiffWorklistAndVolatility(t *testing.T) {
	base := "../../../examples/perm-diff-baseline.json"
	cur := "../../../examples/perm-diff-current.json"
	// Reverse pair: two rows lost coverage, worklist
	// skeleton names them and is labelled not runnable.
	code, out, errOut := runCLI("perm-diff", "--emit-worklist", cur, base)
	if code != 0 {
		t.Fatalf("worklist exit = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"NOT runnable as-is", "DELETE", "/api/notes/{noteId}"} {
		if !strings.Contains(out, want) {
			t.Errorf("worklist missing %q:\n%s", want, out)
		}
	}
	if code, _, _ := runCLI("perm-diff", "--max-change-percent", "1", base, cur); code != 1 {
		t.Errorf("max-change-percent 1 exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("perm-diff", "--max-change-percent=100", base, cur); code != 0 {
		t.Errorf("max-change-percent=100 exit = %d, want 0", code)
	}
	for _, args := range [][]string{
		{"perm-diff", "--min-coverage", "10", "--min-coverage", "20", base, cur},
		{"perm-diff", "--min-coverage", "0x10", base, cur},
		{"perm-diff", "--max-change-percent", "1e2", base, cur},
		{"perm-diff", "--max-change-percent", "-5", base, cur},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%v exit = %d, want 2", args, code)
		}
	}
}

func TestClientReportCoverageDiff(t *testing.T) {
	dir := t.TempDir()
	diffPath := filepath.Join(dir, "diff.json")
	code, out, errOut := runCLI("perm-diff", "--json", "--fail-on-regression",
		"../../../examples/perm-diff-baseline.json",
		"../../../examples/perm-diff-current.json")
	if code != 1 {
		t.Fatalf("perm-diff exit = %d, stderr: %s", code, errOut)
	}
	if err := os.WriteFile(diffPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("client-report",
		"--coverage", "../../../examples/perm-coverage-report.json",
		"--coverage-diff", diffPath,
		"../../../examples/client-report-sample-pack.json")
	if code != 0 {
		t.Fatalf("client-report exit = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{
		"Coverage change since baseline (perm-diff)",
		"Planned rows: 36 -> 36",
		"executed rows: 4 -> 6",
		"authenticity is not verified",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q", want)
		}
	}
	// Hand-edited gate pass beside regressions refuses.
	raw, err := os.ReadFile(diffPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := filepath.Join(dir, "edited-diff.json")
	if err := os.WriteFile(edited, []byte(strings.Replace(string(raw),
		`"tripped": true`, `"tripped": false`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("client-report", "--coverage-diff", edited,
		"../../../examples/client-report-sample-pack.json"); code == 0 {
		t.Error("hand-edited diff accepted by client-report")
	}
}
