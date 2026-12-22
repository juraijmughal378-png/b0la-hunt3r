package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
)

// --workflow (2026-12-22): also write bola-negative.yml
// (negtest.GenerateWorkflow) into --out-dir at 0600, under
// the same overwrite/--force discipline as the suite
// artefacts, and list it in the --json summary's files.

func TestCmdNegtestWorkflowHappyPath(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")

	code, out, errOut := runNegtest("--workflow", "--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "2 case(s)") {
		t.Fatalf("stdout missing case count: %s", out)
	}
	// Written directly into --out-dir under its base name,
	// not nested under .github/workflows/.
	path := filepath.Join(outDir, "bola-negative.yml")
	if filepath.Base(negtest.WorkflowFilename) != "bola-negative.yml" {
		t.Fatalf("WorkflowFilename base=%q want bola-negative.yml",
			filepath.Base(negtest.WorkflowFilename))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("workflow file is empty")
	}
	for _, want := range []string{
		"name: BOLA negative authorization",
		"permissions:",
		"${{ secrets.",
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("workflow missing %q:\n%s", want, data)
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("workflow perm=%o want 600", perm)
	}
	if !strings.Contains(out, "bola-negative.yml") {
		t.Fatalf("stdout missing workflow name: %s", out)
	}
	if _, err := os.Stat(filepath.Join(outDir, ".github")); !os.IsNotExist(err) {
		t.Fatalf("workflow nested under .github (stat err=%v)", err)
	}
	// The rest of the suite is still written.
	for _, name := range []string{
		negtest.GoTestFilename,
		negtest.ShellFilename,
		negtest.ManifestFilename,
	} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestCmdNegtestNoWorkflowByDefault(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")

	code, out, errOut := runNegtest("--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(outDir, "bola-negative.yml")); !os.IsNotExist(err) {
		t.Fatalf("workflow written without --workflow (stat err=%v)", err)
	}
	if strings.Contains(out, "bola-negative.yml") {
		t.Fatalf("stdout lists workflow without --workflow: %s", out)
	}
}

func TestCmdNegtestWorkflowJSONSummary(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")

	code, out, errOut := runNegtest(
		"--workflow", "--json", "--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	var summary struct {
		CaseCount int      `json:"case_count"`
		Files     []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("summary not JSON: %v (%s)", err, out)
	}
	if summary.CaseCount != 2 {
		t.Fatalf("case_count=%d want 2", summary.CaseCount)
	}
	want := []string{
		negtest.GoTestFilename,
		negtest.ShellFilename,
		negtest.ManifestFilename,
		"bola-negative.yml",
	}
	if strings.Join(summary.Files, ",") != strings.Join(want, ",") {
		t.Fatalf("files=%v want %v", summary.Files, want)
	}
	// Summary carries names and counts only: no workflow
	// contents, endpoint paths or identities.
	for _, leak := range []string{
		"/api/v1/orders", "alice", "secrets.", "pull_request",
	} {
		if strings.Contains(out, leak) {
			t.Fatalf("summary leaks %q: %s", leak, out)
		}
	}
}

func TestCmdNegtestWorkflowOverwriteRefusalAndForce(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A pre-existing workflow alone must refuse the whole
	// write: no suite artefacts may appear either.
	target := filepath.Join(outDir, "bola-negative.yml")
	if err := os.WriteFile(target, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runNegtest("--workflow", "--out-dir", outDir, input)
	if code != 2 {
		t.Fatalf("overwrite exit=%d want 2", code)
	}
	if !strings.Contains(errOut, "bola-negative.yml") ||
		!strings.Contains(errOut, "--force") {
		t.Fatalf("refusal should name file and --force: %s", errOut)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "tampered" {
		t.Fatalf("refused run modified existing workflow: %s", data)
	}
	for _, name := range []string{
		negtest.GoTestFilename,
		negtest.ShellFilename,
		negtest.ManifestFilename,
	} {
		if _, err := os.Stat(filepath.Join(outDir, name)); !os.IsNotExist(err) {
			t.Fatalf("refused run created %s (stat err=%v)", name, err)
		}
	}

	// --force replaces it and tightens permissions back.
	code, _, errOut = runNegtest(
		"--workflow", "--force", "--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("force exit=%d stderr=%s", code, errOut)
	}
	data, err = os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "tampered" || len(data) == 0 {
		t.Fatal("force run did not replace existing workflow")
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("forced workflow perm=%o want 600", perm)
	}

	// A plain re-run with --workflow refuses again.
	code, _, errOut = runNegtest("--workflow", "--out-dir", outDir, input)
	if code != 2 {
		t.Fatalf("re-run exit=%d want 2 (stderr=%s)", code, errOut)
	}
}

func TestCmdNegtestWorkflowUsage(t *testing.T) {
	if !strings.Contains(negtestUsage, "[--workflow]") {
		t.Fatalf("usage missing [--workflow]: %s", negtestUsage)
	}
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")
	// Duplicate --workflow is a usage error, like the
	// other boolean flags.
	code, _, errOut := runNegtest(
		"--workflow", "--workflow", "--out-dir", outDir, input)
	if code != 2 {
		t.Fatalf("duplicate --workflow exit=%d want 2", code)
	}
	if !strings.Contains(errOut, "usage:") ||
		!strings.Contains(errOut, "[--workflow]") {
		t.Fatalf("stderr missing usage with [--workflow]: %s", errOut)
	}
	if _, err := os.Stat(filepath.Join(outDir, "bola-negative.yml")); !os.IsNotExist(err) {
		t.Fatalf("usage error created workflow (stat err=%v)", err)
	}
}
