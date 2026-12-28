package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CLI 202 (2026-12-28): perm-trend over bundled examples.
func TestPermTrendExamples(t *testing.T) {
	a := "../../../examples/perm-trend-1.json"
	b := "../../../examples/perm-trend-2.json"
	c := "../../../examples/perm-trend-3.json"
	code, out, errOut := runCLI("perm-trend", a, b, c)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{"permutation coverage trend", "snapshots: 3", "FLAPPING ROWS"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if code, _, _ := runCLI("perm-trend", "--fail-on-flap", a, b, c); code != 1 {
		t.Fatalf("fail-on-flap exit=%d, want 1", code)
	}
	code, out, _ = runCLI("perm-trend", "--json", a, b, c)
	if code != 0 || !strings.Contains(out, `"flapping_rows"`) {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	dir := t.TempDir()
	for _, args := range [][]string{
		{"perm-trend"}, {"perm-trend", a, b}, {"perm-trend", "--bogus", a, b, c},
		{"perm-trend", "--min-final-coverage", "101", a, b, c},
		{"perm-trend", "--min-final-coverage", "10", "--min-final-coverage=20", a, b, c},
		{"perm-trend", filepath.Join(dir, "missing.json"), b, c},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatalf("%v exit=%d want 2", args, code)
		}
	}
}

func TestClientReportCoverageTrend(t *testing.T) {
	dir := t.TempDir()
	trendPath := filepath.Join(dir, "trend.json")
	code, out, errOut := runCLI("perm-trend", "--json", "--fail-on-flap",
		"../../../examples/perm-trend-1.json", "../../../examples/perm-trend-2.json", "../../../examples/perm-trend-3.json")
	if code != 1 {
		t.Fatalf("perm-trend exit=%d stderr=%s", code, errOut)
	}
	if err := os.WriteFile(trendPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut = runCLI("client-report", "--format", format, "--coverage-trend", trendPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("client-report %s exit=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "Coverage trend across snapshots (perm-trend)") && !strings.Contains(out, "coverage-trend-heading") {
			t.Fatalf("report %s missing trend section", format)
		}
	}
	raw, _ := os.ReadFile(trendPath)
	edited := filepath.Join(dir, "edited.json")
	os.WriteFile(edited, []byte(strings.Replace(string(raw), `"flapping_rows": 1`, `"flapping_rows": 0`, 1)), 0o600)
	if code, _, _ := runCLI("client-report", "--coverage-trend", edited, "../../../examples/client-report-sample-pack.json"); code == 0 {
		t.Error("hand-edited trend accepted")
	}
}
