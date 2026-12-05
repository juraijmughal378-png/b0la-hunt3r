package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Mirrors the legacy-front-end cases of tests/test_cli.py, plus the
// validate-config command the identities port wires up.

func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestNoArgsPrintsBannerAndUsage(t *testing.T) {
	code, out, _ := runCLI()
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "verification-first BOLA hunter") {
		t.Fatal("banner tagline missing")
	}
	if !strings.Contains(out, "validate-config") {
		t.Fatal("usage missing validate-config")
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI("--version")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, version) {
		t.Fatalf("version output %q does not contain %q", out, version)
	}
}

func TestBareTargetOutOfScopeRefused(t *testing.T) {
	code, _, errOut := runCLI("https://example.com")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "REFUSED") {
		t.Fatalf("stderr %q missing REFUSED", errOut)
	}
}

func TestBareTargetInScope(t *testing.T) {
	code, out, _ := runCLI("http://127.0.0.1:3000")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "Target in scope") {
		t.Fatalf("stdout %q missing 'Target in scope'", out)
	}
}

const goodConfig = `identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer test-token-alice"
  - label: bob
    cookies:
      session: "test-session-bob"
`

const badConfig = `identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer test-token-alice"
`

func writeTemp(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identities.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidateConfigGood(t *testing.T) {
	code, out, _ := runCLI("validate-config", writeTemp(t, goodConfig))
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "Config OK") {
		t.Fatalf("stdout %q missing 'Config OK'", out)
	}
	// Names are printed; auth values must never leak (mirrors the
	// Python suite's no-secret-leak assertions).
	if strings.Contains(out, "test-token-alice") || strings.Contains(out, "test-session-bob") {
		t.Fatal("auth value leaked into validate-config output")
	}
}

func TestValidateConfigBad(t *testing.T) {
	code, _, errOut := runCLI("validate-config", writeTemp(t, badConfig))
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "INVALID CONFIG") {
		t.Fatalf("stderr %q missing 'INVALID CONFIG'", errOut)
	}
}

const goodHar = `{"log": {"version": "1.2", "entries": [
  {"request": {"method": "GET", "url": "http://127.0.0.1:8888/api/things/1", "headers": [{"name": "Authorization", "value": "Bearer SECRET"}]},
   "response": {"status": 200, "content": {"text": "{\"id\": 1}", "mimeType": "application/json"}}},
  {"request": {"method": "POST", "url": "http://127.0.0.1:8888/api/things", "headers": [], "postData": {"text": "{\"name\": \"x\"}"}},
   "response": {"status": 201, "content": {"text": "{\"id\": 2}", "mimeType": "application/json"}}}
]}}`

func TestImportHarConvertsAndDropsAuth(t *testing.T) {
	harPath := filepath.Join(t.TempDir(), "cap.har")
	if err := os.WriteFile(harPath, []byte(goodHar), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "export.json")
	code, out, _ := runCLI("import-har", harPath, "--as", "alice", "--out", outPath)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "Imported 2 exchanges") {
		t.Fatalf("stdout %q missing 'Imported 2 exchanges'", out)
	}
	if !strings.Contains(out, "as 'alice'") {
		t.Fatalf("stdout %q missing label", out)
	}
	written, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), "SECRET") {
		t.Fatal("export contains capture auth material")
	}
	if !strings.Contains(string(written), `"identity_label": "alice"`) {
		t.Fatalf("export %s missing alice label", written)
	}
}

func TestImportHarMissingFile(t *testing.T) {
	code, _, errOut := runCLI("import-har", filepath.Join(t.TempDir(), "nope.har"), "--as", "alice", "--out", filepath.Join(t.TempDir(), "out.json"))
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "ERROR: cannot import HAR") {
		t.Fatalf("stderr %q missing import error", errOut)
	}
}

func TestImportHarRequiresLabelAndOut(t *testing.T) {
	harPath := filepath.Join(t.TempDir(), "cap.har")
	if err := os.WriteFile(harPath, []byte(goodHar), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"import-har", harPath, "--out", filepath.Join(t.TempDir(), "o.json")},
		{"import-har", harPath, "--as", "alice"},
		{"import-har", harPath},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 {
			t.Fatalf("args %v: exit = %d, want 2", args, code)
		}
		if !strings.Contains(errOut, "usage:") {
			t.Fatalf("args %v: stderr %q missing usage", args, errOut)
		}
	}
}

func TestImportHarRejectsNonHar(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "not.har")
	if err := os.WriteFile(badPath, []byte(`[{"identity_label": "alice"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("import-har", badPath, "--as", "alice", "--out", filepath.Join(t.TempDir(), "o.json"))
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "ERROR: cannot import HAR") {
		t.Fatalf("stderr %q missing import error", errOut)
	}
}

func writeJSON(t *testing.T, dir, name string, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAnalyzeSampleExport(t *testing.T) {
	code, out, _ := runCLI("analyze", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"objects: 8",
		"alice: 6 objects",
		"bob: 2 objects",
		"true conflicts: 4",
		"shared objects: 2",
		"expectations: 8",
		"as_expected: 7",
		"inconclusive: 1",
		"policy_violation: 1",
		"[policy_violation] bob -> object 42",
		"[inconclusive] bob -> object 44",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestAnalyzeMissingExport(t *testing.T) {
	code, _, errOut := runCLI("analyze", "does-not-exist.json")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "ERROR") {
		t.Fatalf("stderr %q missing ERROR", errOut)
	}
}

func TestCoverageFixture(t *testing.T) {
	dir := t.TempDir()
	spec := map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/api/things/{id}": map[string]any{"get": map[string]any{"operationId": "getThing"}},
			"/api/admin/users": map[string]any{"get": map[string]any{"operationId": "listUsers"}},
		},
	}
	specPath := writeJSON(t, dir, "spec.json", spec)
	export := []map[string]any{{
		"identity_label": "alice",
		"method":         "GET",
		"url":            "http://127.0.0.1:3000/api/things/42",
		"status":         200,
		"request_body":   "",
		"response_body":  `{"id": 42}`,
	}}
	exportPath := writeJSON(t, dir, "export.json", export)
	code, out, _ := runCLI("coverage", "--spec", specPath, exportPath)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"operations in spec: 2",
		"covered: 1",
		"uncovered: 1",
		"alice: 1 operations",
		"GET /api/admin/users (listUsers)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestCoverageBundledExample(t *testing.T) {
	code, out, _ := runCLI("coverage", "--spec", "../../../examples/sample-spec.json", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "operations in spec: 3") {
		t.Fatalf("stdout missing 'operations in spec: 3':\n%s", out)
	}
	if !strings.Contains(out, "uncovered: 1") {
		t.Fatalf("stdout missing 'uncovered: 1':\n%s", out)
	}
}

func TestExposureFixture(t *testing.T) {
	dir := t.TempDir()
	spec := map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/api/things/{id}": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{
										"type":       "object",
										"properties": map[string]any{"id": map[string]any{"type": "integer"}},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	specPath := writeJSON(t, dir, "spec.json", spec)
	export := []map[string]any{{
		"identity_label": "alice",
		"method":         "GET",
		"url":            "http://127.0.0.1:3000/api/things/42",
		"status":         200,
		"request_body":   "",
		"response_body":  `{"id": 42, "password_hash": "abc"}`,
	}}
	exportPath := writeJSON(t, dir, "export.json", export)
	code, out, _ := runCLI("exposure", "--spec", specPath, exportPath)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"findings: 2", "[undeclared_field]", "[sensitive_field]", "password_hash"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	// Field paths are printed; values never are.
	if strings.Contains(out, "abc") {
		t.Fatalf("response value leaked into exposure output:\n%s", out)
	}
}

func TestJwtClaimsFixture(t *testing.T) {
	b64 := func(data map[string]any) string {
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	token := b64(map[string]any{"alg": "RS256"}) + "." +
		b64(map[string]any{"sub": "6", "role": "user", "exp": 1}) + ".sig"
	config := "identities:\n" +
		"  - label: alice\n" +
		"    auth_headers:\n" +
		"      Authorization: 'Bearer " + token + "'\n" +
		"  - label: bob\n" +
		"    auth_headers:\n" +
		"      Authorization: 'Bearer " + token + "'\n"
	code, out, _ := runCLI("jwt-claims", writeTemp(t, config))
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"alg RS256", "role", "differing claims: (none)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	// The token itself is never echoed back.
	if strings.Contains(out, token) || strings.Contains(out, "eyJ") {
		t.Fatalf("token leaked into jwt-claims output:\n%s", out)
	}
}

func TestDepgraphFixture(t *testing.T) {
	dir := t.TempDir()
	schema := func() map[string]any {
		return map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string"}},
		}
	}
	responses := func() map[string]any {
		return map[string]any{
			"200": map[string]any{
				"content": map[string]any{
					"application/json": map[string]any{"schema": schema()},
				},
			},
		}
	}
	spec := map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/api/posts": map[string]any{
				"post": map[string]any{"responses": responses()},
			},
			"/api/posts/{postId}": map[string]any{
				"get": map[string]any{"responses": responses()},
			},
			"/api/orphans/{orphanId}": map[string]any{
				"get": map[string]any{"responses": responses()},
			},
		},
	}
	specPath := writeJSON(t, dir, "spec.json", spec)
	code, out, _ := runCLI("depgraph", "--spec", specPath)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"edges: 1",
		"POST /api/posts --(id)--> GET /api/posts/{postId}",
		"unresolved consumers: 1",
		"GET /api/orphans/{orphanId}",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestIdsCommandOnSampleExport(t *testing.T) {
	code, out, _ := runCLI("ids", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"Identifier-format profiles",
		"api/things/{id}",
		"kind: sequential",
		"predictable: yes",
		"api/products/{id}",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestIdsEntropyMatchesPythonFloat(t *testing.T) {
	// Pins the `ids` entropy line to Python's float repr: 122.0,
	// not Go's %v 122.
	code, out, _ := runCLI("ids", "../../../labs/recordings/crapi-alice.har.json", "../../../labs/recordings/crapi-bob.har.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "entropy (rough): ~122.0 bits") {
		t.Fatalf("stdout missing 'entropy (rough): ~122.0 bits':\n%s", out)
	}
}

func TestSpecSecurityCommandOnCrapiSpec(t *testing.T) {
	code, out, _ := runCLI("spec-security", "--spec", "../../../labs/specs/crapi-openapi-spec.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"Spec security inventory", "operations: 44"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}
