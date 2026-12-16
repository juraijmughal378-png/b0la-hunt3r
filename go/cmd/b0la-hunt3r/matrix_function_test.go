package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Matrix function checks + declared-role enforcement
// (2026-12-16). The actionLab fixture serves the
// canary marker from /vuln/admin/users to any
// authenticated identity and defends
// /safe/admin/users with a role check.

// writeRoleIdentities writes an identities file from
// (label, role) pairs; auth values follow the
// actionLab convention (actionAuth(label)), so label
// "admin" is the lab admin and "bob" the low user.
func writeRoleIdentities(t *testing.T, dir string, pairs ...[2]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("identities:\n")
	for _, p := range pairs {
		b.WriteString("  - label: " + p[0] + "\n")
		if p[1] != "" {
			b.WriteString("    role: " + p[1] + "\n")
		}
		b.WriteString("    auth_headers:\n      Authorization: \"" + actionAuth(p[0]) + "\"\n")
	}
	path := filepath.Join(dir, "identities.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writePlan(t *testing.T, dir string, checks []map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"checks": checks})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func labHits(lab *actionLab) int {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	return lab.hits
}

func TestAuthzMatrixFunctionChecks(t *testing.T) {
	lab, srv, ids, markerFile := actionSetup(t)
	dir := filepath.Dir(ids)
	planPath := writePlan(t, dir, []map[string]any{
		{"name": "admin-users-vuln", "kind": "function",
			"url": srv.URL + "/vuln/admin/users", "method": "GET"},
		{"name": "admin-users-safe", "kind": "function",
			"url": srv.URL + "/safe/admin/users"},
	})
	jsonOut := filepath.Join(dir, "matrix.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "admin", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath,
		"--json-out", jsonOut}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 {
		t.Fatalf("exit=%d, want 1 (reportable function finding)\nstdout:\n%s\nstderr:\n%s",
			code, out, stderr.String())
	}
	if !strings.Contains(out, "admin-users-vuln | GET | CONFIRMED | function_level | true") ||
		!strings.Contains(out, "admin-users-safe | GET | NOT_CONFIRMED | function_level | false") ||
		!strings.Contains(out, "reportable findings: 1") {
		t.Fatalf("unexpected matrix output:\n%s", out)
	}
	if strings.Contains(out, lab.marker) || strings.Contains(out, actionAuth("bob")) {
		t.Fatal("raw marker or credential printed by authz-matrix")
	}
	data, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var rows []matrixRow
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want 2", rows)
	}
	if rows[0].Kind != "function" || !rows[0].Reportable || rows[0].Class != "function_level" ||
		rows[1].Kind != "function" || rows[1].Verdict != "NOT_CONFIRMED" || rows[1].Reportable {
		t.Fatalf("matrix JSON rows wrong: %+v", rows)
	}
	if strings.Contains(string(data), lab.marker) || strings.Contains(string(data), actionAuth("admin")) {
		t.Fatal("secret leaked into matrix JSON")
	}
}

func TestAuthzMatrixFunctionExpectAndNamedAdmin(t *testing.T) {
	// Owner alice is a plain user; the function check
	// names its own admin identity from the file and
	// proves with expect_contains (the marker value the
	// admin route serves) instead of the marker file.
	lab, srv, _, markerFile := actionSetup(t)
	dir := t.TempDir()
	ids := writeRoleIdentities(t, dir,
		[2]string{"alice", "user"}, [2]string{"admin", "admin"}, [2]string{"bob", "user"})
	planPath := writePlan(t, dir, []map[string]any{
		{"name": "admin-users", "kind": "function", "admin": "admin",
			"url": srv.URL + "/vuln/admin/users", "expect_contains": lab.marker},
	})
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "admin-users | GET | CONFIRMED | function_level | true") {
		t.Fatalf("exit=%d stdout=%s stderr=%s, want reportable function row",
			code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), lab.marker) {
		t.Fatal("raw expect value printed")
	}
}

func TestVerifyActionRoleRefusalsPreTraffic(t *testing.T) {
	cases := []struct {
		name  string
		pairs [][2]string
		want  string
	}{
		{"admin declared user",
			[][2]string{{"admin", "user"}, {"bob", "user"}}, "not \"admin\""},
		{"admin declared anonymous",
			[][2]string{{"admin", "anonymous"}, {"bob", "user"}}, "not \"admin\""},
		{"as declared admin",
			[][2]string{{"admin", "admin"}, {"bob", "admin"}}, "declared role \"admin\""},
		{"unknown role is load error",
			[][2]string{{"admin", "superuser"}, {"bob", "user"}}, "unknown role"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lab, srv, _, markerFile := actionSetup(t)
			ids := writeRoleIdentities(t, t.TempDir(), tc.pairs...)
			var stdout, stderr bytes.Buffer
			code := run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
				"--url", srv.URL + "/vuln/admin/users", "--marker-file", markerFile}, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("exit=%d, want 2 refusal\nstdout:%s\nstderr:%s", code, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %s, want containing %q", stderr.String(), tc.want)
			}
			if hits := labHits(lab); hits != 0 {
				t.Fatalf("lab received %d requests, want 0 (pre-traffic refusal)", hits)
			}
		})
	}
	// Declared-correct roles run normally.
	lab, srv, _, markerFile := actionSetup(t)
	ids := writeRoleIdentities(t, t.TempDir(),
		[2]string{"admin", "admin"}, [2]string{"bob", "user"})
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
		"--url", srv.URL + "/vuln/admin/users", "--marker-file", markerFile}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("declared-correct roles exit=%d stdout=%s stderr=%s, want 1",
			code, stdout.String(), stderr.String())
	}
	if labHits(lab) == 0 {
		t.Fatal("declared-correct run sent no traffic")
	}
}

func TestAuthzMatrixFunctionRoleRefusalPreTraffic(t *testing.T) {
	// Owner alice (role user) would be the default
	// admin baseline for the function check: the whole
	// matrix refuses before any traffic, including the
	// read check listed first.
	lab, srv, _, markerFile := actionSetup(t)
	dir := t.TempDir()
	ids := writeRoleIdentities(t, dir,
		[2]string{"alice", "user"}, [2]string{"admin", "admin"}, [2]string{"bob", "user"})
	planPath := writePlan(t, dir, []map[string]any{
		{"name": "read-first", "kind": "read", "read_url": srv.URL + "/vuln/admin/users"},
		{"name": "admin-users", "kind": "function", "url": srv.URL + "/vuln/admin/users"},
	})
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "not \"admin\"") {
		t.Fatalf("exit=%d stderr=%s, want 2 role refusal", code, stderr.String())
	}
	if hits := labHits(lab); hits != 0 {
		t.Fatalf("lab received %d requests, want 0 (whole-plan pre-check)", hits)
	}

	// Unknown per-check admin label also refuses pre-traffic.
	planPath = writePlan(t, dir, []map[string]any{
		{"name": "admin-users", "kind": "function", "admin": "root",
			"url": srv.URL + "/vuln/admin/users"},
	})
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "not in identities file") {
		t.Fatalf("exit=%d stderr=%s, want 2 unknown-admin refusal", code, stderr.String())
	}
	if hits := labHits(lab); hits != 0 {
		t.Fatalf("lab received %d requests, want 0", hits)
	}
}
