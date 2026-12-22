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

// --sarif wiring for cmdReportLint: the reportlint SARIF
// 2.1.0 log (Result.MarshalSARIFJSON) instead of the text
// or --json view, mutually exclusive with --json, exit
// codes unchanged (0 pass / 1 lint errors / 2 usage or
// input error).

type reportLintSARIFShape struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID string `json:"id"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
		} `json:"results"`
	} `json:"runs"`
}

func decodeReportLintSARIF(t *testing.T, out string) reportLintSARIFShape {
	t.Helper()
	var shape reportLintSARIFShape
	if err := json.Unmarshal([]byte(out), &shape); err != nil {
		t.Fatalf("--sarif output is not valid JSON: %v\n%s", err, out)
	}
	if shape.Version != "2.1.0" || !strings.Contains(shape.Schema, "sarif-2.1.0") {
		t.Fatalf("--sarif version=%q schema=%q, want SARIF 2.1.0", shape.Version, shape.Schema)
	}
	if len(shape.Runs) != 1 || shape.Runs[0].Tool.Driver.Name != "B0LA-HUNT3R" {
		t.Fatalf("--sarif runs/driver shape wrong: %s", out)
	}
	return shape
}

func TestReportLintSARIFPassAndWarningsOnly(t *testing.T) {
	code, out, errOut := runReportLintCmd(t, reportLintPassDoc, "--sarif")
	if code != 0 || errOut != "" {
		t.Fatalf("pass --sarif exit=%d err=%s out=%s", code, errOut, out)
	}
	shape := decodeReportLintSARIF(t, out)
	if len(shape.Runs[0].Results) != 0 {
		t.Fatalf("pass --sarif results=%+v, want none", shape.Runs[0].Results)
	}
	// Empty results render as [], never null, and no text
	// verdict header leaks into the SARIF document.
	if !strings.Contains(out, `"results": []`) ||
		strings.Contains(out, "Report lint:") {
		t.Fatalf("pass --sarif out=%s", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("pass --sarif output lacks trailing newline: %q", out[len(out)-1:])
	}

	// Warnings do not block: still exit 0, warning-level
	// SARIF result carrying the issue code as rule id.
	code, out, _ = runReportLintCmd(t, `{"title":"Clean result","findings":[]}`, "--sarif")
	shape = decodeReportLintSARIF(t, out)
	if code != 0 || len(shape.Runs[0].Results) != 1 ||
		shape.Runs[0].Results[0].RuleID != "no_findings" ||
		shape.Runs[0].Results[0].Level != "warning" {
		t.Fatalf("warnings-only --sarif exit=%d out=%s", code, out)
	}
}

func TestReportLintSARIFFailAndRedacted(t *testing.T) {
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
	code, out, errOut := runReportLintCmd(t, doc, "--sarif")
	if code != 1 {
		t.Fatalf("fail --sarif exit=%d, want 1; out=%s err=%s", code, out, errOut)
	}
	if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
		t.Fatalf("secret echoed: out=%s err=%s", out, errOut)
	}
	shape := decodeReportLintSARIF(t, out)
	byRule := map[string]string{}
	for _, r := range shape.Runs[0].Results {
		byRule[r.RuleID] = r.Level
	}
	for _, rule := range []string{
		"counts_mismatch", "missing_canary_proof",
		"missing_fix_recommendation", "secret_shaped_string",
	} {
		if byRule[rule] != "error" {
			t.Fatalf("fail --sarif rule %q level=%q, want error; out=%s",
				rule, byRule[rule], out)
		}
	}
	// Every result's rule is declared in the driver rules.
	declared := map[string]bool{}
	for _, rule := range shape.Runs[0].Tool.Driver.Rules {
		declared[rule.ID] = true
	}
	for rule := range byRule {
		if !declared[rule] {
			t.Fatalf("fail --sarif rule %q not declared; out=%s", rule, out)
		}
	}
	// Deterministic: same input, same bytes.
	code2, out2, _ := runReportLintCmd(t, doc, "--sarif")
	if code2 != code || out2 != out {
		t.Fatalf("fail --sarif not deterministic: exit %d vs %d", code, code2)
	}
}

func TestReportLintSARIFUsageErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(reportLintPassDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	for _, argv := range [][]string{
		{"--sarif"},
		{"--sarif", "--sarif", path},
		{"--sarif", "--json", path},
		{"--json", "--sarif", path},
		{"--sarif", "a.json", "b.json"},
		{"--sarif", filepath.Join(t.TempDir(), "missing.json")},
	} {
		out.Reset()
		errBuf.Reset()
		if code := cmdReportLint(argv, &out, &errBuf); code != 2 {
			t.Fatalf("cmdReportLint(%v) exit=%d, want 2; out=%s err=%s",
				argv, code, out.String(), errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("cmdReportLint(%v) wrote stdout on error: %s", argv, out.String())
		}
	}
	// The mutual-exclusion error is the usage line, which
	// names both flags.
	out.Reset()
	errBuf.Reset()
	if code := cmdReportLint([]string{"--sarif", "--json", path}, &out, &errBuf); code != 2 ||
		!strings.Contains(errBuf.String(), "report-lint [--json|--sarif]") {
		t.Fatalf("--sarif --json exit=%d err=%s, want 2 with usage", code, errBuf.String())
	}
	// Malformed input under --sarif: exit 2, contents
	// never echoed.
	code, outStr, errOut := runReportLintCmd(t, `{"title": "should-not-echo",`, "--sarif")
	if code != 2 || outStr != "" || strings.Contains(errOut, "should-not-echo") {
		t.Fatalf("malformed --sarif exit=%d out=%s err=%s", code, outStr, errOut)
	}
	// Flag after the file is accepted, like --json.
	out.Reset()
	errBuf.Reset()
	if code := cmdReportLint([]string{path, "--sarif"}, &out, &errBuf); code != 0 {
		t.Fatalf("file then --sarif exit=%d err=%s", code, errBuf.String())
	}
	decodeReportLintSARIF(t, out.String())
}
