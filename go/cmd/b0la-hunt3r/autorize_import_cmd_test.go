package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutorizeImportCommand(t *testing.T) {
	code, out, _ := runCLI("autorize-import", "../../../examples/autorize-verdicts-sample.csv")
	if code != 0 || !strings.Contains(out, "indeterminate") || !strings.Contains(out, "sample-read-1") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("autorize-import", "--json", "../../../examples/autorize-verdicts-sample.csv")
	if code != 0 || !strings.Contains(out, `"sample-delete-1": "indeterminate"`) {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("autorize-import"); code != 2 {
		t.Fatalf("no file exit=%d", code)
	}
	if code, _, _ := runCLI("autorize-import", "--json", "--csv", "x.csv"); code != 2 {
		t.Fatalf("both formats exit=%d", code)
	}
	// Credential-carrying export refused whole, secret not echoed.
	dir := t.TempDir()
	p := filepath.Join(dir, "v.csv")
	if err := os.WriteFile(p, []byte("case_id,authorization,verdict\nc1,Bearer SECRETVALUE,Bypassed!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("autorize-import", p)
	if code != 2 || strings.Contains(out+errOut, "SECRETVALUE") {
		t.Fatalf("credential export exit=%d out=%s err=%s", code, out, errOut)
	}
}

func TestAutorizeImportTruthScoring(t *testing.T) {
	// Sample: read TP, delete uncertain (vulnerable),
	// function FP (shared-data), soft200 missing (safe).
	code, out, _ := runCLI("autorize-import",
		"--truth", "../../../examples/autorize-ground-truth-sample.json",
		"../../../examples/autorize-verdicts-sample.csv")
	if code != 0 || !strings.Contains(out, "Autorize not run") ||
		!strings.Contains(out, "| TP | 1 |") ||
		!strings.Contains(out, "| FP | 1 |") ||
		!strings.Contains(out, "| Uncertain | 1 |") ||
		!strings.Contains(out, "| Missing | 1 |") ||
		!strings.Contains(out, "sample-soft200-1") {
		t.Fatalf("truth scoring exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("autorize-import", "--json",
		"--truth", "../../../examples/autorize-ground-truth-sample.json",
		"../../../examples/autorize-verdicts-sample.csv")
	if code != 0 || !strings.Contains(out, `"tp": 1`) || !strings.Contains(out, `"uncertain": 1`) {
		t.Fatalf("truth json exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("autorize-import", "--truth"); code != 2 {
		t.Fatalf("--truth without file exit=%d", code)
	}
	if code, _, _ := runCLI("autorize-import", "--csv",
		"--truth", "../../../examples/autorize-ground-truth-sample.json",
		"../../../examples/autorize-verdicts-sample.csv"); code != 2 {
		t.Fatalf("--csv with --truth exit=%d", code)
	}
	if code, _, _ := runCLI("autorize-import",
		"--truth", "../../../examples/nope.json",
		"../../../examples/autorize-verdicts-sample.csv"); code != 2 {
		t.Fatalf("missing truth file exit=%d", code)
	}
	// Credential-bearing ground truth refused, not echoed.
	dir := t.TempDir()
	p := filepath.Join(dir, "truth.json")
	if err := os.WriteFile(p, []byte(
		`[{"case_id":"c1","vulnerable":true,"authorization":"Bearer SECRETVALUE"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("autorize-import", "--truth", p,
		"../../../examples/autorize-verdicts-sample.csv")
	if code != 2 || strings.Contains(out+errOut, "SECRETVALUE") {
		t.Fatalf("credential truth exit=%d out=%s err=%s", code, out, errOut)
	}
}

func TestAutorizeImportFlagHandlingReview(t *testing.T) {
	// Unknown flag value must never echo to stderr.
	_, _, errOut := runCLI("autorize-import", "--api-key=should-not-echo", "x.csv")
	if strings.Contains(errOut, "should-not-echo") {
		t.Fatalf("flag value echoed: %s", errOut)
	}
	// --truth with a flag-like value is a usage error.
	code, _, _ := runCLI("autorize-import", "--truth", "--json", "x.csv")
	if code != 2 {
		t.Fatalf("--truth --json exit=%d, want 2", code)
	}
	// Duplicate flags refused.
	code, _, _ = runCLI("autorize-import", "--json", "--json", "x.csv")
	if code != 2 {
		t.Fatalf("duplicate --json exit=%d, want 2", code)
	}
}
