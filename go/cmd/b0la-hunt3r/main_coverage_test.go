package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// main package's biggest gap was the "no findings"
// branch of nearly every inventory command: each
// prints its quiet message only when a non-empty
// export yields nothing. One benign exchange is
// quiet for every inventory, so a single sweep runs
// all of them through those branches. main() itself
// stays uncovered by design — the test harness calls
// run() directly.
func TestInventoryCommandsQuietOnBenignExport(t *testing.T) {
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "benign.json")
	benign := `[{"identity_label": "alice", "method": "GET", "url": "https://api.example.test/v1/docs", "status": 200, "request_body": "", "response_body": "{\"title\": \"a\"}"}]`
	if err := os.WriteFile(exportPath, []byte(benign), 0o644); err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(dir, "spec.json")
	spec := `{"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}}`
	if err := os.WriteFile(specPath, []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	plain := []string{
		"analyze", "ids", "xloc",
		"existoracle", "grants", "secondpath", "actionlevel",
		"versiondrift", "adminpath", "fieldvis",
		"tenantid", "redirect", "enumeration", "errorleak",
		"methodmix", "chainleak", "workflow", "rebind",
		"graphql", "websocket", "recovery", "upload",
		"login-throttle", "ssrf", "debugpath", "xxe",
		"cors-preflight", "sensitive-file", "cache-deception",
		"oauth", "jwt-alg", "host-inject", "proto-pollution",
		"safety-policy", "signals", "api-cost", "webhook",
		"signed-url", "header-policy", "api-key-leak",
		"deserial", "zombie-api", "business-flow", "pageable",
		"pii-leak", "search-filter", "bench",
	}
	for _, cmd := range plain {
		code, out, errOut := runCLI(cmd, exportPath)
		if code != 0 {
			t.Errorf("%s: exit = %d, stderr = %q", cmd, code, errOut)
		}
		_ = out
	}
	// Spec-only commands take no export.
	for _, cmd := range []string{"auth-asym", "depgraph", "spec-security"} {
		code, _, errOut := runCLI(cmd, "--spec", specPath)
		if code != 0 {
			t.Errorf("%s: exit = %d, stderr = %q", cmd, code, errOut)
		}
	}
	// Spec + export commands.
	for _, cmd := range []string{"coverage", "exposure", "bulk", "shadow"} {
		code, _, errOut := runCLI(cmd, "--spec", specPath, exportPath)
		if code != 0 {
			t.Errorf("%s: exit = %d, stderr = %q", cmd, code, errOut)
		}
	}
	// jwt-claims takes an identities file: two
	// identities carrying no JWT exercise the
	// no-parseable-JWT branch.
	idsPath := filepath.Join(dir, "identities.yaml")
	ids := "identities:\n  - label: alice\n    auth_headers:\n      Authorization: Bearer <redacted>\n  - label: bob\n    auth_headers:\n      Authorization: Bearer <redacted>\n"
	if err := os.WriteFile(idsPath, []byte(ids), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("jwt-claims", idsPath)
	if code != 0 {
		t.Errorf("jwt-claims: exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "no parseable JWT carried") {
		t.Errorf("jwt-claims stdout = %q", out)
	}
}

func TestCalibrateEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	truth := filepath.Join(dir, "truth.json")
	signals := filepath.Join(dir, "signals.json")
	if err := os.WriteFile(truth, []byte(`{"schema_version": 1, "cases": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signals, []byte(`{"schema_version": 1, "signals": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("calibrate", truth, signals)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "Signal calibration") {
		t.Fatalf("stdout = %q", out)
	}
}

func TestSignalsSarifWriteError(t *testing.T) {
	// --sarif to an unwritable path exercises the
	// write-error branch.
	code, _, errOut := runCLI("signals", "--sarif", "/nonexistent-dir/out.sarif", "../../../examples/sample-export.json")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "ERROR") {
		t.Fatalf("stderr = %q", errOut)
	}
}
