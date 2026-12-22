package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
)

// Regression tests for the 2026-12-22 security/correctness
// review of the taxonomy / negtest / report-lint /
// soft200-judge commands.

func TestReviewTrailingBracketRejected(t *testing.T) {
	// dec.More() is false for a trailing "]"/"}", so these
	// were silently accepted as valid input.
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON+" ]")
	if code, _, _ := runNegtest("--out-dir", filepath.Join(dir, "suite"), input); code != 2 {
		t.Fatalf("negtest trailing ] exit=%d want 2", code)
	}
	if code, _, _ := runReportLintCmd(t, reportLintPassDoc+" }"); code != 2 {
		t.Fatalf("report-lint trailing } exit=%d want 2", code)
	}
	if code, _, _ := runSoft200JudgeCmd(t,
		soft200Doc(200, `{\"error\":\"forbidden\"}`, "")+" ]"); code != 2 {
		t.Fatalf("soft200-judge trailing ] exit=%d want 2", code)
	}
}

func TestReviewTaxonomyInputCappedAndCellBounded(t *testing.T) {
	big := "[" + strings.Repeat(" ", taxonomyMaxInputBytes) + "]"
	path := writeTaxonomyInput(t, big)
	if code, _, errOut := runTaxonomy(path); code != 2 {
		t.Fatalf("oversized taxonomy input exit=%d want 2 (stderr %q)", code, errOut)
	}
	longPath := "/" + strings.Repeat("a", 5000) + `\u001b[31m\u202e`
	doc := `[{"method":"GET","path":"` + longPath +
		`","identifier_location":"path","action_kind":"read","privilege_direction":"horizontal"}]`
	code, out, _ := runTaxonomy(writeTaxonomyInput(t, doc))
	if code != 0 {
		t.Fatalf("taxonomy exit=%d", code)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\u202e") {
		t.Fatal("taxonomy table carries raw control/format characters")
	}
	if strings.Contains(out, strings.Repeat("a", 500)) {
		t.Fatal("taxonomy table cell is unbounded")
	}
}

func TestReviewNegtestForceRollbackKeepsPreExisting(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Pre-existing Go artefact, and the shell artefact path
	// blocked by a directory so the second write fails
	// after the first has been replaced under --force.
	goPath := filepath.Join(outDir, negtest.GoTestFilename)
	if err := os.WriteFile(goPath, []byte("previous suite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(outDir, negtest.ShellFilename), 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runNegtest("--force", "--out-dir", outDir, input)
	if code != 2 {
		t.Fatalf("blocked force write exit=%d want 2", code)
	}
	if _, err := os.Stat(goPath); err != nil {
		t.Fatalf("rollback deleted the pre-existing artefact: %v", err)
	}
	// The manifest was never created and must not appear.
	if _, err := os.Lstat(filepath.Join(outDir, negtest.ManifestFilename)); !os.IsNotExist(err) {
		t.Fatalf("partial suite left behind: manifest stat err=%v", err)
	}
}

func TestReviewReadErrorsDoNotEchoPath(t *testing.T) {
	secretPath := filepath.Join(t.TempDir(), "token-SECRETVALUE.json")
	for name, run := range map[string]func() (int, string, string){
		"report-lint": func() (int, string, string) {
			var out, errBuf strings.Builder
			code := cmdReportLint([]string{secretPath}, &out, &errBuf)
			return code, out.String(), errBuf.String()
		},
		"soft200-judge": func() (int, string, string) {
			var out, errBuf strings.Builder
			code := cmdSoft200Judge([]string{secretPath}, &out, &errBuf)
			return code, out.String(), errBuf.String()
		},
	} {
		code, _, errOut := run()
		if code != 2 {
			t.Fatalf("%s missing file exit=%d want 2", name, code)
		}
		if strings.Contains(errOut, "SECRETVALUE") {
			t.Fatalf("%s error echoes the input path: %q", name, errOut)
		}
	}
}

func TestReviewReportLintHumanOutputSanitised(t *testing.T) {
	doc := `{"title":"T","findings":[{"id":"F1\nFAKE LOG LINE","verdict":"CONFIRMED","severity":"high","endpoint":"/api/orders/{id}"}]}`
	code, out, _ := runReportLintCmd(t, doc)
	if code != 1 {
		t.Fatalf("report-lint exit=%d want 1", code)
	}
	if strings.Contains(out, "\nFAKE LOG LINE") {
		t.Fatalf("finding id injected a log line: %q", out)
	}
}
