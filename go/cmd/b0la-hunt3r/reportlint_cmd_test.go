package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tests call cmdReportLint directly: main.go dispatch is
// wired separately.

func runReportLintCmd(t *testing.T, content string, extra ...string) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cmdReportLint(append(extra, path), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

const reportLintPassDoc = `{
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
    "canary_proof": true,
    "second_clean_run": true,
    "unauthenticated_control": true,
    "evidence_refs": ["evidence/f-1.json"],
    "fix_recommendation": "Check object ownership server-side on every order read.",
    "taxonomy_family": "OWASP API1:2023 BOLA"
  }]
}`

func TestReportLintPassAndWarningsOnly(t *testing.T) {
	code, out, _ := runReportLintCmd(t, reportLintPassDoc)
	if code != 0 || !strings.Contains(out, "Report lint: PASS") ||
		!strings.Contains(out, "findings=1 errors=0 warnings=0 total=0") {
		t.Fatalf("pass exit=%d out=%s", code, out)
	}
	code, out, _ = runReportLintCmd(t, reportLintPassDoc, "--json")
	var view reportLintView
	if code != 0 || json.Unmarshal([]byte(out), &view) != nil ||
		!view.Pass || view.Summary.Findings != 1 || len(view.Issues) != 0 {
		t.Fatalf("pass json exit=%d out=%s", code, out)
	}
	// Warnings do not block: an empty findings list with
	// no claimed counts is a warning, still exit 0.
	code, out, _ = runReportLintCmd(t, `{"title":"Clean result","findings":[]}`)
	if code != 0 || !strings.Contains(out, "PASS") ||
		!strings.Contains(out, "no_findings") ||
		!strings.Contains(out, "warnings=1") {
		t.Fatalf("warnings-only exit=%d out=%s", code, out)
	}
}

func TestReportLintFailSortedAndRedacted(t *testing.T) {
	// Confirmed without proof elements, counts claiming
	// more than listed, and a secret-shaped string in the
	// body (built by concatenation so no credential-shaped
	// literal sits in the source).
	secret := "gh" + "p_" + strings.Repeat("A", 24)
	doc := fmt.Sprintf(`{
	  "title": "Draft",
	  "body": "token %s",
	  "summary": {"total_findings": 3},
	  "findings": [{
	    "id": "F-9", "class": "object_read", "verdict": "CONFIRMED",
	    "severity": "high", "endpoint": "/api/orders/{id}"
	  }]
	}`, secret)
	code, out, errOut := runReportLintCmd(t, doc)
	if code != 1 || !strings.Contains(out, "Report lint: FAIL") ||
		!strings.Contains(out, "counts_mismatch") ||
		!strings.Contains(out, "missing_canary_proof") ||
		!strings.Contains(out, "missing_fix_recommendation") ||
		!strings.Contains(out, "secret_shaped_string") ||
		!strings.Contains(out, "[redacted]") {
		t.Fatalf("fail exit=%d out=%s err=%s", code, out, errOut)
	}
	if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
		t.Fatalf("secret echoed: out=%s err=%s", out, errOut)
	}
	// Issues print in the package's sorted order: errors
	// first, then code alphabetically.
	code, out, _ = runReportLintCmd(t, doc, "--json")
	var view reportLintView
	if code != 1 || json.Unmarshal([]byte(out), &view) != nil || view.Pass {
		t.Fatalf("fail json exit=%d out=%s", code, out)
	}
	if view.Summary.Errors == 0 || view.Summary.Total != len(view.Issues) {
		t.Fatalf("fail json summary=%+v issues=%d", view.Summary, len(view.Issues))
	}
	for i := 1; i < len(view.Issues); i++ {
		a, b := view.Issues[i-1], view.Issues[i]
		if a.Severity == "warning" && b.Severity == "error" {
			t.Fatalf("issues not sorted errors-first: %+v", view.Issues)
		}
		if a.Severity == b.Severity && a.Code > b.Code {
			t.Fatalf("issues not sorted by code: %+v", view.Issues)
		}
	}
	if strings.Contains(out, secret) {
		t.Fatalf("json secret echoed: %s", out)
	}
}

func TestReportLintMalformedAndFlagHandling(t *testing.T) {
	// Malformed JSON: exit 2, file contents never echoed.
	code, _, errOut := runReportLintCmd(t, `{"title": "should-not-echo",`)
	if code != 2 || strings.Contains(errOut, "should-not-echo") {
		t.Fatalf("malformed exit=%d err=%s", code, errOut)
	}
	// Unknown field and trailing data are input errors.
	for _, doc := range []string{
		`{"title":"x","bogus_field":1}`,
		`{"title":"x"} {"title":"y"}`,
		`{"title": 42}`,
	} {
		if code, _, _ := runReportLintCmd(t, doc); code != 2 {
			t.Fatalf("doc %s exit=%d, want 2", doc, code)
		}
	}
	var out, errBuf bytes.Buffer
	for _, argv := range [][]string{
		{},
		{"--json"},
		{"a.json", "b.json"},
		{"--json", "--json", "a.json"},
		{"--bogus=should-not-echo", "a.json"},
		{filepath.Join(t.TempDir(), "missing.json")},
	} {
		out.Reset()
		errBuf.Reset()
		if code := cmdReportLint(argv, &out, &errBuf); code != 2 ||
			strings.Contains(errBuf.String(), "should-not-echo") {
			t.Fatalf("cmdReportLint(%v) exit=%d err=%s, want 2 without echo",
				argv, code, errBuf.String())
		}
	}
}

// CleanupVerified / IntegrityLabel wiring (2026-12-26):
// supplied false/empty reach the gate; absent stays nil
// and invents nothing; an authenticity overclaim errors.
func TestReportLintCleanupAndIntegrityWiring(t *testing.T) {
	doc := strings.Replace(reportLintPassDoc, `"taxonomy_family": "OWASP API1:2023 BOLA"`,
		`"taxonomy_family": "OWASP API1:2023 BOLA", "cleanup_verified": false, "integrity_label": ""`, 1)
	code, out, _ := runReportLintCmd(t, doc)
	if code != 0 || !strings.Contains(out, "cleanup_not_verified") ||
		!strings.Contains(out, "missing_integrity_label") {
		t.Fatalf("wiring exit=%d out=%s", code, out)
	}
	doc = strings.Replace(reportLintPassDoc, `"taxonomy_family": "OWASP API1:2023 BOLA"`,
		`"taxonomy_family": "OWASP API1:2023 BOLA", "cleanup_verified": true, "integrity_label": "signature verified"`, 1)
	code, out, _ = runReportLintCmd(t, doc)
	if code != 1 || !strings.Contains(out, "authenticity_overclaim") {
		t.Fatalf("overclaim exit=%d out=%s", code, out)
	}
	// Absent fields: clean pass, nothing invented.
	code, out, _ = runReportLintCmd(t, reportLintPassDoc)
	if code != 0 || strings.Contains(out, "cleanup_not_verified") ||
		strings.Contains(out, "missing_integrity_label") {
		t.Fatalf("absent exit=%d out=%s", code, out)
	}
}
