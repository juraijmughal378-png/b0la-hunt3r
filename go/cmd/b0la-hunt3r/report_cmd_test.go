package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanLintAndMatrixReportCommands(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"checks":[{"name":"put","read_url":"http://127.0.0.1:8888/notes/1","write_method":"PUT","write_url":"http://127.0.0.1:8888/notes/1","write_body":"{}","restore_url":"http://127.0.0.1:8888/notes/1","restore_body":"{\"body\":\"{{marker}}\"}"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"checks":[{"name":"x","read_url":"http://127.0.0.1:8888/notes/1","write_method":"GET","write_url":"http://127.0.0.1:8888/notes/1","write_body":"{{marker}}"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"plan-lint", good}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "OK") {
		t.Fatalf("good plan exit/stdout: %s %s", stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := run([]string{"plan-lint", bad}, &stdout, &stderr); code != 2 ||
		!strings.Contains(stdout.String(), "error") {
		t.Fatalf("bad plan should exit 2: %s", stdout.String())
	}
	if code := run([]string{"plan-lint"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bare plan-lint exit=%d, want 2", code)
	}

	matrixJSON := filepath.Join(dir, "matrix.json")
	if err := os.WriteFile(matrixJSON, []byte(
		`[{"name":"put-other","method":"PUT","verdict":"CONFIRMED","class":"object_write","reportable":true,"cleanup_verified":true,"detail":"bob modified alice object","duration_ms":12}]`),
		0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code := run([]string{"matrix-report", "--owner", "alice", "--as", "bob",
		"--in", matrixJSON}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "put-other") ||
		!strings.Contains(stdout.String(), "alice") {
		t.Fatalf("matrix-report exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if code := run([]string{"matrix-report"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bare matrix-report exit=%d, want 2", code)
	}
}

func TestMutatePlanCommand(t *testing.T) {
	dir := t.TempDir()
	export := filepath.Join(dir, "export.json")
	body := `[{"identity_label":"alice","method":"GET","url":"http://127.0.0.1:3000/api/things/42","status":200,"request_body":"","response_body":"{}"}]`
	if err := os.WriteFile(export, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI("mutate-plan", "--owner-id", "42", "--other-id", "99", export)
	if code != 0 || !strings.Contains(out, "/api/things/99") {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("mutate-plan", "--owner-id", "42", export); code != 2 {
		t.Fatalf("missing other-id code=%d, want 2", code)
	}
}
