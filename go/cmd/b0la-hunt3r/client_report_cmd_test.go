package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func writePackFixture(t *testing.T, dir, name string) string {
	t.Helper()
	const h = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ex := func(role, identity string) proofcontract.Exchange {
		return proofcontract.Exchange{
			Role: role, Identity: identity, Method: "GET",
			URL:    "http://127.0.0.1:8888/api/vehicle/123?token=querysecret000",
			Status: 200, RequestSHA256: h, ResponseSHA256: h, Redacted: true,
		}
	}
	pack := proofcontract.Pack{
		SchemaVersion: proofcontract.SchemaVersion,
		Tool:          proofcontract.Tool{Name: "b0la-hunt3r", Version: "0.1.0"},
		Finding: proofcontract.Finding{
			Title: "BOLA: bob accessed alice's private object", Severity: "high",
			OWASP: "API1:2023", CWE: "CWE-639",
		},
		Identities: proofcontract.Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:     proofcontract.Canary{MarkerSHA256: h},
		Exchanges: []proofcontract.Exchange{
			ex(proofcontract.RoleOwnerBaseline, "alice"),
			ex(proofcontract.RoleAccessed, "bob"),
			ex(proofcontract.RoleReproduction, "bob"),
		},
		Oracle: proofcontract.Oracle{
			Verdict: proofcontract.VerdictConfirmed, Rule: "canary_marker",
			Detail: "marker b0la-canary-0123456789abcdef0123456789abcdef for alice.private@example.com",
		},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: proofcontract.Safety{
			ScopeHosts: []string{"127.0.0.1:8888"}, Methods: []string{"GET"},
			WritesExcluded: true,
		},
		Redaction:   proofcontract.Redaction{Attested: true, Fields: []string{"authorization"}},
		Remediation: "Scope the lookup by owner; return 404; add a two-user test.",
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClientReportCommand(t *testing.T) {
	dir := t.TempDir()
	pack := writePackFixture(t, dir, "pack.json")
	rows, err := json.Marshal([]matrixreport.Row{
		{Name: "vehicle-read", Kind: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true, CleanupVerified: true, Detail: "confirmed twice"},
	})
	if err != nil {
		t.Fatal(err)
	}
	matrix := filepath.Join(dir, "matrix.json")
	if err := os.WriteFile(matrix, rows, 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI("client-report", "--title", "Acme assessment",
		"--client", "Acme", "--date", "2026-12-16", "--matrix", matrix, pack)
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, want := range []string{"# Acme assessment", "**1 confirmed finding(s).**",
		"## Methodology", "## Limitations (honest)", "#### Retest instructions"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	for _, secret := range []string{"b0la-canary-0123456789abcdef0123456789abcdef",
		"alice.private@example.com", "querysecret000"} {
		if strings.Contains(out, secret) {
			t.Errorf("client report leaked %q", secret)
		}
	}

	htmlOut := filepath.Join(dir, "report.html")
	code, out, _ = runCLI("client-report", "--format", "html", "--out", htmlOut, pack)
	if code != 0 || !strings.Contains(out, "1 confirmed finding(s)") {
		t.Fatalf("html exit=%d out=%s", code, out)
	}
	raw, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "<!DOCTYPE html>") ||
		strings.Contains(string(raw), "querysecret000") {
		t.Fatalf("html report wrong/leaky:\n%s", raw)
	}

	// Matrix-only is allowed; nothing at all is usage.
	if code, out, _ := runCLI("client-report", "--matrix", matrix); code != 0 ||
		!strings.Contains(out, "No confirmed findings") {
		t.Fatalf("matrix-only exit=%d out=%s", code, out)
	}
	for _, argv := range [][]string{
		{"client-report"},
		{"client-report", "--bogus", pack},
		{"client-report", "--format", "pdf", pack},
		{"client-report", "--matrix"},
		{"client-report", filepath.Join(dir, "missing.json")},
	} {
		if code, _, _ := runCLI(argv...); code != 2 {
			t.Errorf("%v exit=%d want 2", argv, code)
		}
	}
}
