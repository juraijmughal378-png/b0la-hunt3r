package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// End-to-end pipeline (2026-12-22): one confirmed BOLA
// finding flows through the CLI 191-195 commands in
// order — taxonomy classifies it, negtest generates the
// regression suite, report-lint gates the client report,
// soft200-judge decides the enforcement response, and
// verify-pack seals then verifies the evidence pack.
// Every leg goes through runCLI (the real dispatch in
// main.go), not the cmd* functions directly, with valid
// inputs in temp files: exit codes and on-disk artefacts
// are asserted at each step.

func pipeline20261222Write(t *testing.T, dir, name, contents string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func pipeline20261222Artefact(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("artefact %s: %v", filepath.Base(path), err)
	}
	if len(data) == 0 {
		t.Fatalf("artefact %s is empty", filepath.Base(path))
	}
	return data
}

func TestPipeline20261222EndToEnd(t *testing.T) {
	dir := t.TempDir()

	// 1. taxonomy: classify the read + delete findings.
	taxonomyInput := pipeline20261222Write(t, dir, "taxonomy-findings.json", `[
	  {"method":"GET","path":"/api/orders/{id}","identifier_location":"path","action_kind":"read","privilege_direction":"horizontal"},
	  {"method":"DELETE","path":"/api/orders/{id}","identifier_location":"path","action_kind":"delete","privilege_direction":"horizontal"}
	]`)
	code, out, errOut := runCLI("taxonomy", taxonomyInput)
	if code != 0 || errOut != "" {
		t.Fatalf("taxonomy exit=%d err=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"BOLA taxonomy (2 findings)",
		"Summary: total=2 classified=2 unclassified=0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("taxonomy out missing %q:\n%s", want, out)
		}
	}
	// Persist the --json view as the pipeline artefact
	// and prove it round-trips.
	code, out, errOut = runCLI("taxonomy", "--json", taxonomyInput)
	if code != 0 || errOut != "" {
		t.Fatalf("taxonomy --json exit=%d err=%s out=%s", code, errOut, out)
	}
	taxonomyArtefact := pipeline20261222Write(t, dir, "taxonomy.json", out)
	var taxonomyParsed taxonomyView
	if err := json.Unmarshal(
		pipeline20261222Artefact(t, taxonomyArtefact), &taxonomyParsed,
	); err != nil {
		t.Fatalf("taxonomy artefact not JSON: %v", err)
	}
	if taxonomyParsed.Summary.Total != 2 ||
		taxonomyParsed.Summary.Classified != 2 ||
		len(taxonomyParsed.Classifications) != 2 {
		t.Fatalf("taxonomy artefact summary=%+v classifications=%d",
			taxonomyParsed.Summary, len(taxonomyParsed.Classifications))
	}

	// 2. negtest: generate the negative-authorization
	// regression suite for the same findings.
	negtestInput := pipeline20261222Write(t, dir, "negtest-findings.json",
		negtestFindingsJSON)
	suiteDir := filepath.Join(dir, "suite")
	code, out, errOut = runCLI("negtest", "--out-dir", suiteDir, negtestInput)
	if code != 0 {
		t.Fatalf("negtest exit=%d err=%s out=%s", code, errOut, out)
	}
	if !strings.Contains(out, "2 case(s)") {
		t.Fatalf("negtest out missing case count:\n%s", out)
	}
	for _, name := range []string{
		negtest.GoTestFilename,
		negtest.ShellFilename,
		negtest.ManifestFilename,
	} {
		pipeline20261222Artefact(t, filepath.Join(suiteDir, name))
		if !strings.Contains(out, name) {
			t.Fatalf("negtest out missing artefact %s:\n%s", name, out)
		}
	}

	// 3. report-lint: the client report carrying the
	// confirmed finding passes the quality gate.
	reportInput := pipeline20261222Write(t, dir, "report.json",
		reportLintPassDoc)
	code, out, errOut = runCLI("report-lint", reportInput)
	if code != 0 || errOut != "" ||
		!strings.Contains(out, "Report lint: PASS") ||
		!strings.Contains(out, "findings=1 errors=0") {
		t.Fatalf("report-lint exit=%d err=%s out=%s", code, errOut, out)
	}

	// 4. soft200-judge: a soft-200 error body on the
	// cross-identity request is enforcement, exit 0.
	responsesInput := pipeline20261222Write(t, dir, "responses.json",
		soft200Doc(200, `{\"error\":\"forbidden\"}`, ""))
	code, out, errOut = runCLI("soft200-judge", responsesInput)
	if code != 0 || errOut != "" ||
		!strings.Contains(out, "judge: enforced") ||
		!strings.Contains(out, "rule=soft200_error_body") ||
		!strings.Contains(out, "soft200=true") {
		t.Fatalf("soft200-judge exit=%d err=%s out=%s", code, errOut, out)
	}

	// 5. verify-pack: seal a minimal contract-valid pack
	// (fixture built exactly as verify_pack_cmd_test.go
	// builds it), then verify the sealed pack.
	packDir := verifyPackTempDir(t)
	code, out, errOut = runCLI("verify-pack", "--write-manifest", packDir)
	if code != 0 || errOut != "" ||
		!strings.Contains(out, "wrote manifest.json covering 4 file(s)") {
		t.Fatalf("verify-pack seal exit=%d err=%s out=%s", code, errOut, out)
	}
	manifestPath := filepath.Join(packDir, packverify.ManifestFile)
	pipeline20261222Artefact(t, manifestPath)
	info, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode=%v, want 0600", info.Mode().Perm())
	}

	code, out, errOut = runCLI("verify-pack", packDir)
	if code != 0 || errOut != "" ||
		!strings.Contains(out, "verified: 4 file(s) match manifest.json") {
		t.Fatalf("verify-pack exit=%d err=%s out=%s", code, errOut, out)
	}
	code, out, errOut = runCLI("verify-pack", "--json", packDir)
	var packView verifyPackView
	if code != 0 || errOut != "" ||
		json.Unmarshal([]byte(out), &packView) != nil {
		t.Fatalf("verify-pack --json exit=%d err=%s out=%s", code, errOut, out)
	}
	if !packView.Valid || packView.Files != 4 ||
		len(packView.ChainSHA256) != 64 ||
		packView.Problems == nil || len(packView.Problems) != 0 {
		t.Fatalf("verify-pack --json view=%+v", packView)
	}
}

// Negative leg: a report claiming CONFIRMED without the
// canary proof must fail the gate (exit 1, not a usage
// error) and name the missing proof element.
func TestPipeline20261222ReportLintMissingProofFails(t *testing.T) {
	dir := t.TempDir()
	reportInput := pipeline20261222Write(t, dir, "report-no-proof.json", `{
	  "title": "Access control assessment",
	  "client": "Example Co",
	  "executive_summary": "One confirmed object-level authorisation flaw.",
	  "summary": {"total_findings": 1, "confirmed_findings": 1, "by_severity": {"high": 1}},
	  "findings": [{
	    "id": "F-1",
	    "title": "Cross-account order read",
	    "class": "object_read",
	    "verdict": "CONFIRMED",
	    "severity": "high",
	    "endpoint": "/api/orders/{id}",
	    "owner_identity": "owner-a",
	    "attacker_identity": "attacker-b",
	    "second_clean_run": true,
	    "unauthenticated_control": true,
	    "evidence_refs": ["evidence/f-1.json"],
	    "fix_recommendation": "Check object ownership server-side on every order read.",
	    "taxonomy_family": "OWASP API1:2023 BOLA"
	  }]
	}`)
	code, out, errOut := runCLI("report-lint", reportInput)
	if code != 1 || errOut != "" ||
		!strings.Contains(out, "Report lint: FAIL") ||
		!strings.Contains(out, "missing_canary_proof") {
		t.Fatalf("report-lint missing-proof exit=%d err=%s out=%s, want 1 FAIL naming missing_canary_proof",
			code, errOut, out)
	}
}
