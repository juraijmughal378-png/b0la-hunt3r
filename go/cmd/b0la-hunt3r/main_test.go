package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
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
	// Analyze headings/verdicts are colourful bold by design
	// (2026-12-25); assert on the plain text underneath.
	out = regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(out, "")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"objects: 8",
		"alice: 6 objects",
		"bob: 2 objects",
		"true conflicts: 3 (1 on shared/public objects — not BOLA targets)",
		"object 42: owner alice kept, also claimed by bob",
		"shared-object conflicts (public content, not BOLA targets):",
		"object 7: owner alice kept, also claimed by bob",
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

// The sample export yields exactly one policy_violation and one
// inconclusive verdict, so --sarif must write a SARIF 2.1.0 log
// with exactly those two results.
func TestAnalyzeSarifFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	code, out, _ := runCLI("analyze", "--sarif", path, "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "SARIF report: "+path+" (2 results)") {
		t.Fatalf("stdout missing SARIF line:\n%s", out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("sarif file not written: %v", err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatalf("sarif file is not valid JSON: %v", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 {
		t.Fatalf("unexpected sarif log: %+v", log)
	}
	levels := map[string]string{}
	for _, result := range log.Runs[0].Results {
		levels[result.RuleID] = result.Level
	}
	if levels["BOLA_POLICY_VIOLATION"] != "error" || levels["BOLA_INCONCLUSIVE"] != "note" {
		t.Fatalf("unexpected result levels: %v", levels)
	}
}

func TestAnalyzeSarifFlagNeedsValue(t *testing.T) {
	code, _, errOut := runCLI("analyze", "--sarif")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage:") {
		t.Fatalf("stderr %q missing usage", errOut)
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
		"      Authorization: 'Bearer " + b64(map[string]any{"alg": "RS256", "typ": "JWT"}) + "." + b64(map[string]any{"sub": "7", "role": "user", "exp": 1}) + ".sig'\n"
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
	// Pins the `ids` entropy line to Python's float
	// repr (one decimal, e.g. ~122.0), not Go's %v
	// integer form. The exact value depends on the
	// gitignored lab recordings and changes on every
	// re-seed, so the FORMAT is pinned, not the number
	// (2026-12-20: re-seeding crAPI broke the exact
	// value pin twice in one day).
	code, out, _ := runCLI("ids", "../../../labs/recordings/crapi-alice.har.json", "../../../labs/recordings/crapi-bob.har.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !regexp.MustCompile(`entropy \(rough\): ~[0-9]+\.[0-9] bits`).MatchString(out) {
		t.Fatalf("stdout missing entropy line in Python float format:\n%s", out)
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

// TestAuthAsymCommandOnCrapiSpec: the crAPI spec declares the same
// auth on every operation of a multi-verb path, so the check must
// report zero asymmetries — an honest negative, not a miss.
func TestAuthAsymCommandOnCrapiSpec(t *testing.T) {
	code, out, _ := runCLI("auth-asym", "--spec", "../../../labs/specs/crapi-openapi-spec.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"asymmetries: 0", "none: every write declares auth at least as strong as its read"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestAuthAsymCommandFlagsDolibarrPattern: a spec with the
// CVE-2026-71507 shape (secured GET, undeclared PUT/DELETE) must
// flag both writes and name the kind.
func TestAuthAsymCommandFlagsDolibarrPattern(t *testing.T) {
	spec := `{"openapi": "3.0.0", "paths": {
		"/thirdparties/{id}/bankaccounts": {
			"get": {"security": [{"bearerAuth": []}]},
			"post": {},
			"put": {}
		},
		"/thirdparties/{id}/bankaccounts/{rowid}": {
			"get": {"security": [{"bearerAuth": []}]},
			"put": {},
			"delete": {}
		}
	}, "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}}`
	path := writeTempFile(t, t.TempDir(), "dolibarr.json", spec)
	code, out, _ := runCLI("auth-asym", "--spec", path)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"asymmetries: 4",
		"write-undeclared-while-read-secured",
		"a caller refused the read could still perform the write",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestXlocCommandFlagsConflicts: an export with a path-vs-query
// conflict, a duplicate query parameter and an array ID must flag
// all three shapes.
func TestXlocCommandFlagsConflicts(t *testing.T) {
	export := `[
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/orders/1043?order_id=1044", "status": 200, "request_body": "", "response_body": "{}"},
		{"identity_label": "bob", "method": "GET", "url": "http://127.0.0.1:3000/api/order?user_id=123&user_id=456", "status": 200, "request_body": "", "response_body": "{}"},
		{"identity_label": "alice", "method": "POST", "url": "http://127.0.0.1:3000/api/users", "status": 200, "request_body": "{\"user_id\": [42, 99]}", "response_body": "{}"}
	]`
	path := writeTempFile(t, t.TempDir(), "xloc.json", export)
	code, out, _ := runCLI("xloc", path)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 3",
		"conflicts: 3",
		"[cross-location]",
		"[duplicate-param]",
		"[array-id]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestXlocCommandOnSampleExport: the bundled sample has no
// cross-location identifiers, so the inventory is empty.
func TestXlocCommandOnSampleExport(t *testing.T) {
	code, out, _ := runCLI("xloc", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"conflicts: 0", "no identifier carries conflicting values"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestExistoracleCommandFlagsStatusSplit: an export where one
// endpoint template returns both 403 and 404 must flag the status
// split, and a second template with only identical 404s must
// report no split.
func TestExistoracleCommandFlagsStatusSplit(t *testing.T) {
	export := `[
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/orders/1043", "status": 403, "request_body": "", "response_body": "{\"error\":\"forbidden\"}"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/orders/1044", "status": 404, "request_body": "", "response_body": "{\"error\":\"not_found\"}"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/users/7", "status": 404, "request_body": "", "response_body": "{\"error\":\"not_found\"}"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/users/8", "status": 404, "request_body": "", "response_body": "{\"error\":\"not_found\"}"}
	]`
	path := writeTempFile(t, t.TempDir(), "existoracle.json", export)
	code, out, _ := runCLI("existoracle", path)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"templates with 403/404 errors: 2",
		"GET /api/orders/{id} [status_split]",
		"GET /api/users/{id} [no_split_observed]",
		"maps which IDs exist",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestExistoracleCommandOnSampleExport: the bundled sample has a
// single 403 on one template, so the analysis reports it as
// inconclusive — too few errors to compare.
func TestExistoracleCommandOnSampleExport(t *testing.T) {
	code, out, _ := runCLI("existoracle", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"templates with 403/404 errors: 1", "GET /api/things/{id} [inconclusive]", "too few to compare"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestGrantsCommandFlagsOutlivingGrant: an export where a follow
// is revoked and the digest still delivers the document must flag
// outlives_revocation, while a second grant that is never touched
// again reports unvalidated.
func TestGrantsCommandFlagsOutlivingGrant(t *testing.T) {
	export := `[
		{"identity_label": "alice", "method": "POST", "url": "http://127.0.0.1:3000/api/documents/123/follow", "status": 201, "request_body": "", "response_body": "{\"id\": 9}"},
		{"identity_label": "alice", "method": "POST", "url": "http://127.0.0.1:3000/api/documents/123/unfollow", "status": 200, "request_body": "", "response_body": "{\"ok\": true}"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/digest", "status": 200, "request_body": "", "response_body": "{\"items\": [{\"document_id\": 123}]}"},
		{"identity_label": "bob", "method": "POST", "url": "http://127.0.0.1:3000/api/documents/456/subscribe", "status": 200, "request_body": "{\"frequency\": \"daily\"}", "response_body": "{\"ok\": true}"}
	]`
	path := writeTempFile(t, t.TempDir(), "grants.json", export)
	code, out, _ := runCLI("grants", path)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"grants found: 2",
		"outlives_revocation: 1",
		"unvalidated: 1",
		"follow POST /api/documents/{id}/follow by alice on 123 [outlives_revocation]",
		"subscribe POST /api/documents/{id}/subscribe by bob on 456 [unvalidated]",
		"the grant outlived its revocation",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestGrantsCommandOnSampleExport: the bundled sample holds only
// plain reads, so the inventory is empty.
func TestGrantsCommandOnSampleExport(t *testing.T) {
	code, out, _ := runCLI("grants", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"grants found: 0", "no grant-creating requests in the recordings"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestSecondpathCommandFlagsMultiRouteFamily: an export where one
// object is reached through the detail route, a nested route, a
// bulk call, and an export route must flag the family, classify
// each second path, and report the unchecked verdict (no refusal
// observed anywhere).
func TestSecondpathCommandFlagsMultiRouteFamily(t *testing.T) {
	export := `[
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/documents/123", "status": 200, "request_body": "", "response_body": "{\"id\": 123}"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/documents/123/comments", "status": 200, "request_body": "", "response_body": "{\"items\": []}"},
		{"identity_label": "alice", "method": "POST", "url": "http://127.0.0.1:3000/api/documents/batch", "status": 200, "request_body": "{\"ids\": [123, 124]}", "response_body": "{}"},
		{"identity_label": "bob", "method": "GET", "url": "http://127.0.0.1:3000/api/documents/123/export", "status": 200, "request_body": "", "response_body": "{\"id\": 123}"}
	]`
	path := writeTempFile(t, t.TempDir(), "secondpath.json", export)
	code, out, _ := runCLI("secondpath", path)
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"families with second paths: 1",
		"second_path_unchecked: 1",
		"object 123 [second_path_unchecked] (primary: GET /api/documents/{id})",
		"[nested] GET /api/documents/{id}/comments",
		"[bulk] POST /api/documents/batch",
		"max batch 2",
		"[export] GET /api/documents/{id}/export",
		"no 401/403/404 was ever observed",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestSecondpathCommandOnSampleExport: the bundled sample holds
// each object on a single route, so the inventory is empty.
func TestSecondpathCommandOnSampleExport(t *testing.T) {
	code, out, _ := runCLI("secondpath", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"families with second paths: 0", "reached through a single route"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestBulkCommandFlagsSampleFixtures: the bundled bulk spec
// declares a public batch op with a 207 (weaker auth, visible
// outcomes) and a secured bulk-update op with no 207 (matching
// auth, per-item outcomes unverifiable).
func TestBulkCommandFlagsSampleFixtures(t *testing.T) {
	code, out, _ := runCLI("bulk", "--spec", "../../../examples/bulk-sample-spec.json", "../../../examples/bulk-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 6",
		"bulk operations: 2",
		"auth_weaker_than_single: 1",
		"auth_matches_single: 1",
		"partial_success_visible: 1",
		"per_item_auth_unverifiable: 1",
		"POST /api/documents/batch [auth_weaker_than_single, partial_success_visible] (ids-property/id-scalars, hits: 2, max batch: 3)",
		"PUT /api/orders/bulk-update [auth_matches_single, per_item_auth_unverifiable] (array-body/id-objects, hits: 2, max batch: 2)",
		"declares WEAKER authentication",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestBulkCommandOnLabSpecs: neither lab spec declares a bulk
// operation, so the inventory is empty on real specs — an
// honest negative, not a missing feature.
func TestBulkCommandOnLabSpecs(t *testing.T) {
	code, out, _ := runCLI("bulk", "--spec", "../../../labs/specs/crapi-openapi-spec.json", "../../../labs/recordings/crapi-alice.har.json", "../../../labs/recordings/crapi-bob.har.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"bulk operations: 0", "the spec declares no bulk operation"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestRecordCommandWorkers runs the same happy-path recording with
// --workers 4: the exports must be identical to the sequential run
// (same URLs, same order, same bodies).
func TestRecordCommandWorkers(t *testing.T) {
	login := loginTestServer(t, "token", "secret")
	defer login.Close()
	app := recordAppServer(t)
	defer app.Close()
	dir := t.TempDir()
	flowsPath, credsPath := recordFlowsAndCreds(t, dir, login.URL)
	outDir := filepath.Join(dir, "exports")
	code, out, errOut := runCLI("record", "--flows", flowsPath, "--creds", credsPath, "--out-dir", outDir,
		"--workers", "4", app.URL+"/api/things", app.URL+"/api/things/1", app.URL+"/api/things/2")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	for _, label := range []string{"alice", "bob"} {
		if !strings.Contains(out, "Recorded: "+label+": 3 exchanges") {
			t.Fatalf("stdout missing 'Recorded: %s: 3 exchanges':\n%s", label, out)
		}
		path := filepath.Join(outDir, label+".json")
		exchanges, err := recorder.LoadExchanges(path)
		if err != nil {
			t.Fatalf("LoadExchanges(%s): %v", path, err)
		}
		if len(exchanges) != 3 {
			t.Fatalf("%s exchanges = %d, want 3", label, len(exchanges))
		}
		for i, want := range []string{"/api/things", "/api/things/1", "/api/things/2"} {
			if !strings.HasSuffix(exchanges[i].URL, want) {
				t.Fatalf("%s exchange %d URL = %q, want suffix %q (seed order lost)", label, i, exchanges[i].URL, want)
			}
		}
	}
}

// TestRecordCommandWorkersBadValue rejects --workers 0 with usage.
func TestRecordCommandWorkersBadValue(t *testing.T) {
	code, _, errOut := runCLI("record", "--flows", "flows.yaml", "--creds", "creds.yaml", "--out-dir", "out",
		"--workers", "0", "http://127.0.0.1/api/things")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r record") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// loginTestServer mimics one lab login endpoint: it answers the
// posted credentials with a per-label token ("jwt-<label>-1") at the
// given JSON path, so one server can serve every identity.
func loginTestServer(t *testing.T, tokenPath, password string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var creds map[string]string
		_ = json.Unmarshal(raw, &creds)
		if creds["password"] != password {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
			return
		}
		label := strings.SplitN(creds["email"], "@", 2)[0]
		token := "jwt-" + label + "-1"
		w.Header().Set("Content-Type", "application/json")
		if tokenPath == "token" {
			fmt.Fprintf(w, `{"token": %q}`, token)
		} else {
			fmt.Fprintf(w, `{"authentication": {"token": %q}}`, token)
		}
	}))
}

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoginCommandCrapiAndJuice(t *testing.T) {
	crapi := loginTestServer(t, "token", "secret")
	defer crapi.Close()
	juice := loginTestServer(t, "authentication.token", "secret")
	defer juice.Close()
	dir := t.TempDir()
	flows := fmt.Sprintf(`
flows:
  - label: alice
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: %s/rest/user/login
    token_json_path: authentication.token
    header_name: Authorization
    bearer_prefix: true
    cookie_names: [token]
`, crapi.URL, juice.URL)
	creds := `
credentials:
  alice:
    email: alice@lab.local
    password: secret
  bob:
    email: bob@lab.local
    password: secret
`
	flowsPath := writeTempFile(t, dir, "flows.yaml", flows)
	credsPath := writeTempFile(t, dir, "creds.yaml", creds)
	outPath := filepath.Join(dir, "identities.yaml")
	code, out, errOut := runCLI("login", "--flows", flowsPath, "--creds", credsPath, "--out", outPath)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Logged in: alice, bob") {
		t.Fatalf("stdout missing 'Logged in: alice, bob':\n%s", out)
	}
	// Tokens are never printed.
	for _, token := range []string{"jwt-alice-1", "jwt-bob-1"} {
		if strings.Contains(out, token) || strings.Contains(errOut, token) {
			t.Fatalf("output leaks token %s", token)
		}
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("out file missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("out file mode = %o, want 0600", info.Mode().Perm())
	}
	// The written file loads as a valid identities file.
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Bearer jwt-alice-1") || !strings.Contains(string(raw), "Bearer jwt-bob-1") {
		t.Fatalf("out file missing expected auth headers:\n%s", raw)
	}
	if !strings.Contains(string(raw), "token: \"jwt-bob-1\"") {
		t.Fatalf("out file missing Juice token cookie:\n%s", raw)
	}
	// And the login output round-trips through validate-config.
	code, out, errOut = runCLI("validate-config", outPath)
	if code != 0 {
		t.Fatalf("validate-config exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "identities: 2") {
		t.Fatalf("validate-config stdout missing 'identities: 2':\n%s", out)
	}
}

func TestLoginCommandMissingCredentials(t *testing.T) {
	crapi := loginTestServer(t, "token", "secret")
	defer crapi.Close()
	dir := t.TempDir()
	flows := fmt.Sprintf(`
flows:
  - label: alice
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
`, crapi.URL, crapi.URL)
	creds := `
credentials:
  alice:
    email: alice@lab.local
    password: secret
`
	flowsPath := writeTempFile(t, dir, "flows.yaml", flows)
	credsPath := writeTempFile(t, dir, "creds.yaml", creds)
	code, _, errOut := runCLI("login", "--flows", flowsPath, "--creds", credsPath, "--out", filepath.Join(dir, "out.yaml"))
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "no credentials for identity 'bob'") {
		t.Fatalf("stderr missing missing-credentials error:\n%s", errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "out.yaml")); !os.IsNotExist(err) {
		t.Fatal("out file was written despite the error")
	}
}

func TestLoginCommandBadPasswordFails(t *testing.T) {
	crapi := loginTestServer(t, "token", "secret")
	defer crapi.Close()
	dir := t.TempDir()
	flows := fmt.Sprintf(`
flows:
  - label: alice
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
`, crapi.URL, crapi.URL)
	creds := `
credentials:
  alice:
    email: alice@lab.local
    password: secret
  bob:
    email: bob@lab.local
    password: wrong
`
	flowsPath := writeTempFile(t, dir, "flows.yaml", flows)
	credsPath := writeTempFile(t, dir, "creds.yaml", creds)
	code, _, errOut := runCLI("login", "--flows", flowsPath, "--creds", credsPath, "--out", filepath.Join(dir, "out.yaml"))
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(errOut, "login failed") {
		t.Fatalf("stderr missing 'login failed':\n%s", errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "out.yaml")); !os.IsNotExist(err) {
		t.Fatal("out file was written despite the failed login")
	}
}

func TestLoginCommandOutOfScope(t *testing.T) {
	dir := t.TempDir()
	flows := `
flows:
  - label: alice
    login_url: http://example.com/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: http://example.com/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
`
	creds := `
credentials:
  alice:
    email: alice@lab.local
    password: secret
  bob:
    email: bob@lab.local
    password: secret
`
	flowsPath := writeTempFile(t, dir, "flows.yaml", flows)
	credsPath := writeTempFile(t, dir, "creds.yaml", creds)
	code, _, errOut := runCLI("login", "--flows", flowsPath, "--creds", credsPath, "--out", filepath.Join(dir, "out.yaml"))
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(errOut, "not in scope") {
		t.Fatalf("stderr missing scope refusal:\n%s", errOut)
	}
}

func TestLoginCommandUsage(t *testing.T) {
	code, _, errOut := runCLI("login", "--flows", "flows.yaml")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r login") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// recordAppServer answers GETs with a body naming the caller from
// its Authorization header, so a recording can prove which identity
// made each request.
func recordAppServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		label := strings.TrimPrefix(strings.TrimSuffix(auth, "-1"), "Bearer jwt-")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q, "seen_as": %q}`, r.URL.Path, label)
	}))
}

func recordFlowsAndCreds(t *testing.T, dir, loginURL string) (string, string) {
	t.Helper()
	flows := fmt.Sprintf(`
flows:
  - label: alice
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: %s/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
`, loginURL, loginURL)
	creds := `
credentials:
  alice:
    email: alice@lab.local
    password: secret
  bob:
    email: bob@lab.local
    password: secret
`
	return writeTempFile(t, dir, "flows.yaml", flows), writeTempFile(t, dir, "creds.yaml", creds)
}

func TestRecordCommandHappyPath(t *testing.T) {
	login := loginTestServer(t, "token", "secret")
	defer login.Close()
	app := recordAppServer(t)
	defer app.Close()
	dir := t.TempDir()
	flowsPath, credsPath := recordFlowsAndCreds(t, dir, login.URL)
	outDir := filepath.Join(dir, "exports")
	code, out, errOut := runCLI("record", "--flows", flowsPath, "--creds", credsPath, "--out-dir", outDir,
		app.URL+"/api/things", app.URL+"/api/things/1")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	for _, label := range []string{"alice", "bob"} {
		if !strings.Contains(out, "Recorded: "+label+": 2 exchanges") {
			t.Fatalf("stdout missing 'Recorded: %s: 2 exchanges':\n%s", label, out)
		}
		path := filepath.Join(outDir, label+".json")
		exchanges, err := recorder.LoadExchanges(path)
		if err != nil {
			t.Fatalf("LoadExchanges(%s): %v", path, err)
		}
		if len(exchanges) != 2 {
			t.Fatalf("%s exchanges = %d, want 2", label, len(exchanges))
		}
		for _, ex := range exchanges {
			if ex.IdentityLabel != label {
				t.Fatalf("exchange label = %q, want %q", ex.IdentityLabel, label)
			}
			if !strings.Contains(ex.ResponseBody, `"seen_as": "`+label+`"`) {
				t.Fatalf("%s response does not show its own label: %s", label, ex.ResponseBody)
			}
		}
	}
	// The exports feed straight into analyze.
	code, out, errOut = runCLI("analyze", filepath.Join(outDir, "alice.json"), filepath.Join(outDir, "bob.json"))
	if code != 0 {
		t.Fatalf("analyze exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "identities seen: alice, bob") {
		t.Fatalf("analyze stdout missing 'identities seen: alice, bob':\n%s", out)
	}
}

func TestRecordCommandOutOfScope(t *testing.T) {
	login := loginTestServer(t, "token", "secret")
	defer login.Close()
	app := recordAppServer(t)
	defer app.Close()
	dir := t.TempDir()
	flowsPath, credsPath := recordFlowsAndCreds(t, dir, login.URL)
	outDir := filepath.Join(dir, "exports")
	code, _, errOut := runCLI("record", "--flows", flowsPath, "--creds", credsPath, "--out-dir", outDir,
		app.URL+"/api/things", "http://example.com/api/things")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(errOut, "record failed") || !strings.Contains(errOut, "not in scope") {
		t.Fatalf("stderr missing record-failed scope error:\n%s", errOut)
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatal("out dir was created despite the failed record")
	}
}

func TestRecordCommandUsage(t *testing.T) {
	code, _, errOut := runCLI("record", "--flows", "flows.yaml", "--creds", "creds.yaml", "--out-dir", "out")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r record") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

func TestRecordCommandSeedsFile(t *testing.T) {
	login := loginTestServer(t, "token", "secret")
	defer login.Close()
	app := recordAppServer(t)
	defer app.Close()
	dir := t.TempDir()
	flowsPath, credsPath := recordFlowsAndCreds(t, dir, login.URL)
	seeds := "# seed list\n\n" + app.URL + "/api/things\n" + app.URL + "/api/things/1\n"
	seedsPath := writeTempFile(t, dir, "seeds.txt", seeds)
	outDir := filepath.Join(dir, "exports")
	code, out, errOut := runCLI("record", "--flows", flowsPath, "--creds", credsPath, "--out-dir", outDir,
		"--seeds-file", seedsPath, app.URL+"/api/things/2")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	for _, label := range []string{"alice", "bob"} {
		if !strings.Contains(out, "Recorded: "+label+": 3 exchanges") {
			t.Fatalf("stdout missing 'Recorded: %s: 3 exchanges':\n%s", label, out)
		}
		exchanges, err := recorder.LoadExchanges(filepath.Join(outDir, label+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(exchanges) != 3 {
			t.Fatalf("%s exchanges = %d, want 3 (2 from file + 1 from argv)", label, len(exchanges))
		}
		if exchanges[2].URL != app.URL+"/api/things/2" {
			t.Fatalf("third exchange URL = %q, want the argv URL last", exchanges[2].URL)
		}
	}
}

func TestRecordCommandMissingSeedsFile(t *testing.T) {
	login := loginTestServer(t, "token", "secret")
	defer login.Close()
	dir := t.TempDir()
	flowsPath, credsPath := recordFlowsAndCreds(t, dir, login.URL)
	code, _, errOut := runCLI("record", "--flows", flowsPath, "--creds", credsPath, "--out-dir", filepath.Join(dir, "exports"),
		"--seeds-file", filepath.Join(dir, "nope.txt"), "http://127.0.0.1:9/x")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "cannot read seeds file") {
		t.Fatalf("stderr missing seeds-file error:\n%s", errOut)
	}
}

// TestActionlevelCommandFlagsSampleFixture: the bundled
// actionlevel export carries a cross-identity PUT that
// succeeded (documents), a cross-identity DELETE that was
// refused (orders), and a read-only family (invoices).
func TestActionlevelCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("actionlevel", "../../../examples/actionlevel-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 6",
		"object families: 3",
		"write_cross_identity_succeeded: 1",
		"write_cross_identity_refused: 1",
		"write_unexercised: 1",
		"/api/documents/{id} [write_cross_identity_succeeded]",
		"PUT: 1 attempt(s), 1 success(es), 0 refusal(s); cross-identity 1 attempt(s), 1 success(es), 0 refusal(s)",
		"/api/orders/{id} [write_cross_identity_refused]",
		"/api/invoices/{id} [write_unexercised]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestActionlevelCommandUsageError: no exports is a usage
// error, exit 2.
func TestActionlevelCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("actionlevel")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r actionlevel") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestShadowCommandFlagsSampleFixtures: the bundled shadow
// spec declares two operations; the export exercises one,
// hits an undocumented admin route that serves, and an
// undocumented legacy route that refuses.
func TestShadowCommandFlagsSampleFixtures(t *testing.T) {
	code, out, _ := runCLI("shadow", "--spec", "../../../examples/shadow-sample-spec.json", "../../../examples/shadow-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 3 (matched to declared operations: 1)",
		"declared operations: 2 (exercised: 1, zombie: 1)",
		"shadow routes: 2",
		"shadow_route_open: 1",
		"shadow_route_refused: 1",
		"GET /api/admin/users [shadow_route_open]",
		"DELETE /api/legacy/{id} [shadow_route_refused]",
		"GET /api/orders/{id} [zombie_operation]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestShadowCommandUsageError: no spec flag is a usage
// error, exit 2.
func TestShadowCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("shadow")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r shadow") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestVersiondriftCommandFlagsSampleFixture: the bundled
// versiondrift export carries a version-stripping asymmetry
// (images: v2 refuses, unversioned serves) and a uniform
// multi-version family (users: v1 and v2 both serve).
func TestVersiondriftCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("versiondrift", "../../../examples/versiondrift-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"multi-variant families: 2",
		"version_asymmetry: 1",
		"version_uniform: 1",
		"/api/images/{id} [version_asymmetry]",
		"unversioned: 1 hit(s), 1 success(es), 0 refusal(s)",
		"v2: 1 hit(s), 0 success(es), 1 refusal(s)",
		"/api/users/{id} [version_uniform]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestVersiondriftCommandUsageError: no exports is a usage
// error, exit 2.
func TestVersiondriftCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("versiondrift")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r versiondrift") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestAdminpathCommandFlagsSampleFixture: the bundled
// adminpath export carries two open privileged routes and
// one refused internal route.
func TestAdminpathCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("adminpath", "../../../examples/adminpath-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"privileged routes: 3",
		"privileged_route_open: 2",
		"privileged_route_refused: 1",
		"/api/admin/users [privileged_route_open]",
		"/api/admin/invites [privileged_route_open]",
		"/api/internal/cache/{id} [privileged_route_refused]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestAdminpathCommandUsageError: no exports is a usage
// error, exit 2.
func TestAdminpathCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("adminpath")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r adminpath") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestFieldvisCommandFlagsSampleFixture: the bundled
// fieldvis export carries sensitive fields on users, a
// per-identity field difference on profile, and a uniform
// documents template.
func TestFieldvisCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("fieldvis", "../../../examples/fieldvis-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 5",
		"templates with JSON fields: 3",
		"sensitive_fields_exposed: 1",
		"field_set_differs: 1",
		"field_set_uniform: 1",
		"GET /api/users/{id} [sensitive_fields_exposed]",
		"passwordHash",
		"GET /api/profile [field_set_differs]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestFieldvisCommandUsageError: no exports is a usage
// error, exit 2.
func TestFieldvisCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("fieldvis")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r fieldvis") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestTenantidCommandFlagsSampleFixture: the bundled
// tenantid export carries one identity sending two tenant
// values, and a single-value body orgId.
func TestTenantidCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("tenantid", "../../../examples/tenantid-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 3",
		"tenant-ID entries: 2",
		"tenant_id_varies_per_identity: 1",
		"tenant_id_client_supplied: 1",
		"/api/projects tenant_id (query) [tenant_id_varies_per_identity]",
		"/api/invoices orgId (body) [tenant_id_client_supplied]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestTenantidCommandUsageError: no exports is a usage
// error, exit 2.
func TestTenantidCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("tenantid")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r tenantid") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestRedirectCommandFlagsSampleFixture: the bundled
// redirect export carries an external next with a 302, a
// relative next on the same parameter, and an external url
// with no redirect.
func TestRedirectCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("redirect", "../../../examples/redirect-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 3",
		"redirect parameters: 2",
		"redirect_external_observed: 1",
		"redirect_external_sent: 1",
		"/login next (query) [redirect_external_observed]",
		"evil.example",
		"/go url (query) [redirect_external_sent]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestRedirectCommandUsageError: no exports is a usage
// error, exit 2.
func TestRedirectCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("redirect")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r redirect") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestEnumerationCommandFlagsSampleFixture: the bundled
// enumeration export carries bob walking user IDs 100-107
// and alice spread across document IDs.
func TestEnumerationCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("enumeration", "../../../examples/enumeration-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 14",
		"enumeration entries: 2",
		"enumeration_walk: 1",
		"enumeration_spread: 1",
		"bob /api/users/{id} [enumeration_walk]",
		"alice /api/documents/{id} [enumeration_spread]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestEnumerationCommandUsageError: no exports is a usage
// error, exit 2.
func TestEnumerationCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("enumeration")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r enumeration") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestErrorleakCommandFlagsSampleFixture: the bundled
// errorleak export carries a stack trace on users and a
// generic 404 on documents.
func TestErrorleakCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("errorleak", "../../../examples/errorleak-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 2",
		"templates with errors: 2",
		"error_leak_observed: 1",
		"error_generic: 1",
		"/api/users/{id} [error_leak_observed]",
		"stack_trace",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestErrorleakCommandUsageError: no exports is a usage
// error, exit 2.
func TestErrorleakCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("errorleak")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r errorleak") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestMethodmixCommandFlagsSampleFixture: the bundled
// methodmix export carries HEAD succeeding where GET was
// refused, and an open OPTIONS.
func TestMethodmixCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("methodmix", "../../../examples/methodmix-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 3",
		"templates with unusual methods: 2",
		"verb_asymmetry: 1",
		"unusual_method_open: 1",
		"/admin/users/{id} [verb_asymmetry]",
		"/api/documents/{id} [unusual_method_open]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestMethodmixCommandUsageError: no exports is a usage
// error, exit 2.
func TestMethodmixCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("methodmix")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r methodmix") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestSignalsCommandRollsUpFixtures: the adminpath fixture
// through the unified roll-up surfaces the loud
// privileged-route signals.
func TestSignalsCommandRollsUpFixtures(t *testing.T) {
	code, out, _ := runCLI("signals", "../../../examples/adminpath-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"loud",
		"[adminpath] /api/admin/users privileged_route_open",
		"signals are not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestSignalsCommandUsageError: no exports is a usage
// error, exit 2.
func TestSignalsCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("signals")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "usage: b0la-hunt3r signals") {
		t.Fatalf("stderr missing usage:\n%s", errOut)
	}
}

// TestChainleakCommandFlagsSampleFixture: the bundled
// chainleak export carries bob using a vehicle UUID only
// alice was disclosed (served) and an order ID only alice
// was disclosed (refused).
func TestChainleakCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("chainleak", "../../../examples/chainleak-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"chained entries: 2",
		"chained_disclosure_served: 1",
		"chained_disclosure_refused: 1",
		"/api/vehicle/{id}/location [chained_disclosure_served]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "209f5b8b") {
		t.Fatalf("stdout must never print identifier values:\n%s", out)
	}
}

// TestChainleakCommandUsageError: no exports is a usage
// error, exit 2.
func TestChainleakCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("chainleak")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r chainleak") {
		t.Fatalf("exit = %d, stderr %q", code, errOut)
	}
}

// TestWorkflowCommandFlagsSampleFixture: the bundled
// workflow export carries the same order cancelled by both
// identities, a single-identity approve and a refused refund.
func TestWorkflowCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("workflow", "../../../examples/workflow-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"transition templates: 3",
		"transition_cross_identity_served: 1",
		"transition_served: 1",
		"transition_refused_only: 1",
		"/api/orders/{id}/cancel [transition_cross_identity_served]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestWorkflowCommandUsageError: no exports is a usage
// error, exit 2.
func TestWorkflowCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("workflow")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r workflow") {
		t.Fatalf("exit = %d, stderr %q", code, errOut)
	}
}

// TestRebindCommandFlagsSampleFixture: bob binds a project
// only alice was disclosed (served), sends an unknown parent
// reference (served), and is refused a workspace binding.
func TestRebindCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("rebind", "../../../examples/rebind-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"rebinding entries: 3",
		"rebind_cross_identity_served: 1",
		"rebind_unknown_provenance_served: 1",
		"rebind_cross_identity_refused: 1",
		"PATCH /api/documents/{id} [rebind_cross_identity_served]",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "209f5b8b") {
		t.Fatalf("stdout must never print identifier values:\n%s", out)
	}
}

// TestRebindCommandUsageError: no exports is a usage error.
func TestRebindCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("rebind")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r rebind") {
		t.Fatalf("exit = %d, stderr %q", code, errOut)
	}
}

// TestCalibrateCommandScoresFixtures: the bundled truth and
// signals produce one TP, FP, FN and TN, plus one unlabelled
// coverage gap.
func TestCalibrateCommandScoresFixtures(t *testing.T) {
	code, out, _ := runCLI("calibrate", "../../../examples/calibrate-truth.json", "../../../examples/calibrate-signals.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"truth sha256:",
		"overall: TP 1, FP 1, FN 1, TN 1, precision 0.500, recall 0.500, F1 0.500",
		"false positives: 1",
		"false negatives: 1",
		"unlabelled signals: 1",
		"signals are not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestCalibrateCommandUsageError: both files are required.
func TestCalibrateCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("calibrate")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r calibrate") {
		t.Fatalf("exit = %d, stderr %q", code, errOut)
	}
}

// TestSignalsJSONCommandMatchesCalibrateSchema: --json emits
// the versioned envelope calibrate consumes, deduplicated.
func TestSignalsJSONCommandMatchesCalibrateSchema(t *testing.T) {
	code, out, _ := runCLI("signals", "--json", "../../../examples/adminpath-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{`"schema_version": 1`, `"module": "adminpath"`, `"loud": true`} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Unified signal roll-up") {
		t.Fatalf("JSON mode must not print the human report:\n%s", out)
	}
}

// TestSignalsJSONCommandEmptyArray: zero signals still emits
// an empty array, never null.
func TestSignalsJSONCommandEmptyArray(t *testing.T) {
	code, out, _ := runCLI("signals", "--json", "../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, `"signals": []`) && !strings.Contains(out, `"signals": [`) {
		t.Fatalf("stdout missing signals array:\n%s", out)
	}
}

// TestGraphqlCommandFlagsSampleFixture: the bundled GraphQL
// export carries the same user ID served to two identities
// and an answered introspection query.
func TestGraphqlCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("graphql", "../../../examples/graphql-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 4",
		"GraphQL root fields: 3",
		"cross_id_served: 1",
		"introspection_served: 1",
		"query user [cross_id_served]",
		"not a finding",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestGraphqlCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("graphql")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r graphql") {
		t.Fatalf("exit/stderr = %d/%q", code, errOut)
	}
}

func TestSafetyPolicyCommandFlagsSampleFixture(t *testing.T) {
	code, out, _ := runCLI("safety-policy", "../../../examples/safetypolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{
		"exchanges scanned: 6",
		"credential_cross_host: 1",
		"secret_in_url: 1",
		"redirect_leaves_scope: 1",
		"destructive_write_recorded: 1",
		"scope_escape: 1",
		"unsafe_write_no_idempotency: 3",
		"signals, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "example-shared-secret") || strings.Contains(out, "example-secret-value") {
		t.Fatalf("secret value leaked into CLI output:\n%s", out)
	}
}

func TestSafetyPolicyCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("safety-policy")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r safety-policy") {
		t.Fatalf("exit/stderr = %d/%q", code, errOut)
	}
}

func TestProofContractCommandValidFixture(t *testing.T) {
	code, out, _ := runCLI("proof-contract", "../../../examples/proof-contract-example.json")
	if code != 0 || !strings.Contains(out, "valid: pack meets") {
		t.Fatalf("exit/out = %d/%q", code, out)
	}
}

func TestProofContractCommandUsageError(t *testing.T) {
	code, _, errOut := runCLI("proof-contract")
	if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r proof-contract") {
		t.Fatalf("exit/stderr = %d/%q", code, errOut)
	}
}

func TestSignalsSarifExport(t *testing.T) {
	path := t.TempDir() + "/signals.sarif"
	code, out, _ := runCLI("signals", "--sarif", path, "../../../examples/safetypolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0; out:\n%s", code, out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"version": "2.1.0"`,
		"BOLA_SIGNAL_SAFETYPOLICY_SECRET_IN_URL",
		`"level": "warning"`,
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("sarif missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "example-secret-value") {
		t.Fatalf("secret leaked into SARIF:\n%s", data)
	}
}

func TestSignalsMarkdownReport(t *testing.T) {
	path := t.TempDir() + "/report.md"
	code, _, _ := runCLI("signals", "--md", path, "../../../examples/safetypolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"triage report", "Signals are not findings", "secret_in_url"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("report missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "example-secret-value") {
		t.Fatalf("secret leaked into report:\n%s", data)
	}
}

func TestSignalsHTMLReport(t *testing.T) {
	path := t.TempDir() + "/report.html"
	code, _, _ := runCLI("signals", "--html", path, "../../../examples/safetypolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<!DOCTYPE html>", "Signals are not findings", "secret_in_url", "Fix if confirmed"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("html report missing %q", want)
		}
	}
	if strings.Contains(string(data), "example-secret-value") || strings.Contains(string(data), "<script") {
		t.Fatalf("secret or script in html report")
	}
	if code, _, _ := runCLI("signals", "--html"); code != 2 {
		t.Fatalf("missing --html value exit = %d, want 2", code)
	}
}

func TestWebsocketCommand(t *testing.T) {
	code, out, _ := runCLI("websocket", "../../../examples/websocket-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"WebSocket surface inventory", "token_in_url", "plaintext_ws"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "example-token-value") {
		t.Fatalf("token value leaked:\n%s", out)
	}
	if code, _, _ := runCLI("websocket"); code != 2 {
		t.Fatalf("usage exit = %d, want 2", code)
	}
}

func TestRecoveryCommand(t *testing.T) {
	code, out, _ := runCLI("recovery", "../../../examples/recovery-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	for _, want := range []string{"Account-recovery inventory", "recovery_enumeration_split", "reset_token_in_url"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "example-reset-value") {
		t.Fatalf("reset token leaked:\n%s", out)
	}
	if code, _, _ := runCLI("recovery"); code != 2 {
		t.Fatalf("usage exit = %d, want 2", code)
	}
}

func TestSignalsHTMLCalibrationSection(t *testing.T) {
	path := t.TempDir() + "/report.html"
	code, _, _ := runCLI("signals", "--html", path,
		"--calibration", "crAPI=../../../labs/calibration/crapi-truth.json:../../../labs/calibration/crapi-signals.json",
		"../../../examples/safetypolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Calibration", "crAPI", "0.714"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("html missing %q", want)
		}
	}
	if code, _, _ := runCLI("signals", "--html", path, "--calibration", "bad-spec",
		"../../../examples/safetypolicy-sample-export.json"); code != 2 {
		t.Fatalf("bad calibration spec exit = %d, want 2", code)
	}
}

func TestUploadCommand(t *testing.T) {
	code, out, _ := runCLI("upload", "../../../examples/upload-sample-export.json")
	if code != 0 || !strings.Contains(out, "executable_upload_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "shell.php") {
		t.Fatalf("filename leaked:\n%s", out)
	}
	if code, _, _ := runCLI("upload"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestLoginThrottleCommand(t *testing.T) {
	code, out, _ := runCLI("login-throttle", "../../../examples/loginthrottle-sample-export.json")
	if code != 0 || !strings.Contains(out, "no_throttle_observed") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "wrong") {
		t.Fatalf("credential leaked:\n%s", out)
	}
	if code, _, _ := runCLI("login-throttle"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSSRFCommand(t *testing.T) {
	code, out, _ := runCLI("ssrf", "../../../examples/ssrf-sample-export.json")
	if code != 0 || !strings.Contains(out, "metadata_endpoint_referenced") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "169.254") {
		t.Fatalf("destination value leaked:\n%s", out)
	}
	if code, _, _ := runCLI("ssrf"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

// TestUsageListsEveryCommand pins parity between the
// dispatch table in main.go, the printed usage, the
// package header comment, docs/cli-catalogue.md and the
// docs/architecture.md command-group table: all five
// must name exactly the same subcommands (206 named
// subcommands plus the bare <target-url> usage line,
// counted 2027-01-01; mutation-audit is CLI 206). The catalogue usage block
// must equal the printed usage line for line, in order,
// so a flag added to a parser but not to the usage (or
// vice versa) fails here instead of drifting in docs.
// Historical note: dev-log ordinals call signed-url the
// "52nd CLI" because signals (added 2026-12-08) was
// never given an ordinal; this test is what keeps the
// headline count honest. docs/index.md must also list
// every docs/*.md page.
func TestUsageListsEveryCommand(t *testing.T) {
	code, out, _ := runCLI()
	if code != 0 {
		t.Fatalf("exit=%d", code)
	}
	mainSrc, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := os.ReadFile("../../../docs/cli-catalogue.md")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(re *regexp.Regexp, text string) []string {
		seen := map[string]bool{}
		var cmds []string
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				cmds = append(cmds, m[1])
			}
		}
		sort.Strings(cmds)
		return cmds
	}
	dispatch := collect(
		regexp.MustCompile(`case "([a-z][a-z0-9-]*)":\s*\n\s*return cmd`),
		string(mainSrc))
	if len(dispatch) != 206 {
		t.Errorf("dispatch table has %d named subcommands, want 206: %v",
			len(dispatch), dispatch)
	}
	usageRe := regexp.MustCompile(`(?m)^  b0la-hunt3r ([a-z][a-z0-9-]*)`)
	surfaces := map[string][]string{
		"usage":     collect(usageRe, out),
		"catalogue": collect(usageRe, string(catalogue)),
		"header": collect(
			regexp.MustCompile(`(?m)^//\t([a-z][a-z0-9-]*)[ \t]`),
			strings.SplitN(string(mainSrc), "package main", 2)[0]),
	}
	for name, cmds := range surfaces {
		if strings.Join(cmds, ",") != strings.Join(dispatch, ",") {
			t.Errorf("%s commands %v != dispatch %v", name, cmds, dispatch)
		}
	}
	// Catalogue usage block == printed usage, line for
	// line and in order (207 lines incl. <target-url>).
	usageLines := func(text string) []string {
		var lines []string
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "  b0la-hunt3r ") {
				lines = append(lines, strings.TrimRight(line, " \t\r"))
			}
		}
		return lines
	}
	printed, listed := usageLines(out), usageLines(string(catalogue))
	if len(printed) != 207 || len(listed) != 207 {
		t.Errorf("usage lines printed=%d catalogue=%d, want 207 each",
			len(printed), len(listed))
	}
	for i := range printed {
		if i < len(listed) && printed[i] != listed[i] {
			t.Errorf("usage line %d differs:\nprinted:   %q\ncatalogue: %q",
				i, printed[i], listed[i])
		}
	}
	// Architecture command-group table: each row's count
	// cell equals the commands it lists, the rows cover
	// exactly the dispatch set, and the total is 206.
	arch, err := os.ReadFile("../../../docs/architecture.md")
	if err != nil {
		t.Fatal(err)
	}
	rowRe := regexp.MustCompile(`(?m)^\| [^|]+\| (\d+) \| (.+) \|$`)
	cmdRe := regexp.MustCompile("`([a-z][a-z0-9-]*)`")
	var archCmds []string
	total := 0
	for _, row := range rowRe.FindAllStringSubmatch(string(arch), -1) {
		var want int
		if _, err := fmt.Sscanf(row[1], "%d", &want); err != nil {
			t.Fatalf("architecture count cell %q: %v", row[1], err)
		}
		var rowCmds []string
		for _, m := range cmdRe.FindAllStringSubmatch(row[2], -1) {
			rowCmds = append(rowCmds, m[1])
		}
		if len(rowCmds) != want {
			t.Errorf("architecture row %q lists %d commands, count cell %d",
				row[0][:min(60, len(row[0]))], len(rowCmds), want)
		}
		archCmds = append(archCmds, rowCmds...)
		total += want
	}
	sort.Strings(archCmds)
	if total != 206 || strings.Join(archCmds, ",") != strings.Join(dispatch, ",") {
		t.Errorf("architecture groups total=%d cmds=%v, want 206 = dispatch",
			total, archCmds)
	}
	// Docs index lists every docs/*.md page.
	index, err := os.ReadFile("../../../docs/index.md")
	if err != nil {
		t.Fatal(err)
	}
	pages, err := filepath.Glob("../../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range pages {
		name := filepath.Base(page)
		if name != "index.md" && !strings.Contains(string(index), "("+name+")") {
			t.Errorf("docs/index.md does not list %s", name)
		}
	}
}

func TestDebugpathCommand(t *testing.T) {
	code, out, _ := runCLI("debugpath", "../../../examples/debugpath-sample-export.json")
	if code != 0 || !strings.Contains(out, "debug_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
}

func TestXXECommand(t *testing.T) {
	code, out, _ := runCLI("xxe", "../../../examples/xxe-sample-export.json")
	if code != 0 || !strings.Contains(out, "external_entity_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "/etc/passwd") {
		t.Fatalf("entity target leaked:\n%s", out)
	}
}

func TestCorsPreflightCommand(t *testing.T) {
	code, out, _ := runCLI("cors-preflight", "../../../examples/corspreflight-sample-export.json")
	if code != 0 || !strings.Contains(out, "preflight_served_multi_identity") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
}

func TestSensitiveFileCommand(t *testing.T) {
	code, out, _ := runCLI("sensitive-file", "../../../examples/sensitivefile-sample-export.json")
	if code != 0 || !strings.Contains(out, "sensitive_file_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "APP_KEY") {
		t.Fatalf("file content leaked:\n%s", out)
	}
}

func TestCacheDeceptionCommand(t *testing.T) {
	code, out, _ := runCLI("cache-deception", "../../../examples/cachedeception-sample-export.json")
	if code != 0 || !strings.Contains(out, "private_with_static_suffix_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
}

func TestOAuthCommand(t *testing.T) {
	code, out, _ := runCLI("oauth", "../../../examples/oauth-sample-export.json")
	// Review 2026-12-27: 302 implicit issuance is the
	// loudest verdict, ahead of external redirect.
	if code != 0 || !strings.Contains(out, "implicit_flow_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "evil.example.test") {
		t.Fatalf("redirect_uri leaked:\n%s", out)
	}
}

func TestJWTAlgCommand(t *testing.T) {
	code, out, _ := runCLI("jwt-alg", "../../../examples/jwtalg-sample-export.json")
	if code != 0 || !strings.Contains(out, "alg_none_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "eyJhbGciOiJub25l") {
		t.Fatalf("token leaked:\n%s", out)
	}
}

func TestHostInjectCommand(t *testing.T) {
	code, out, _ := runCLI("host-inject", "../../../examples/hostinject-sample-export.json")
	if code != 0 || !strings.Contains(out, "host_param_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "evil.example.test") {
		t.Fatalf("host value leaked:\n%s", out)
	}
}

func TestProtoPollutionCommand(t *testing.T) {
	code, out, _ := runCLI("proto-pollution", "../../../examples/protopollution-sample-export.json")
	if code != 0 || !strings.Contains(out, "proto_key_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
}

func TestAPICostCommand(t *testing.T) {
	code, out, _ := runCLI("api-cost", "../../../examples/apicost-sample-export.json")
	if code != 0 || !strings.Contains(out, "large_page_served") ||
		!strings.Contains(out, "unpaginated_list_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("api-cost"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebhookCommand(t *testing.T) {
	code, out, _ := runCLI("webhook", "../../../examples/webhook-sample-export.json")
	if code != 0 || !strings.Contains(out, "webhook_metadata_callback_referenced") ||
		!strings.Contains(out, "webhook_unsigned_looking_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "169.254") {
		t.Fatalf("destination leaked:\n%s", out)
	}
	if code, _, _ := runCLI("webhook"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSignedURLCommand(t *testing.T) {
	code, out, _ := runCLI("signed-url", "../../../examples/signedurl-sample-export.json")
	if code != 0 || !strings.Contains(out, "signed_url_long_lived") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "example-signature-value") || strings.Contains(out, "report.pdf") {
		t.Fatalf("signature/path leaked:\n%s", out)
	}
	if code, _, _ := runCLI("signed-url"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestHeaderPolicyCommand(t *testing.T) {
	code, out, _ := runCLI("header-policy", "../../../examples/headerpolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"private_response_public_cache",
		"cors_wildcard_with_credentials",
		"hsts_missing",
		"session_cookie_missing_secure",
		"session_cookie_missing_httponly",
		"hardening judged: 3",
		"cookie judged: 1",
		"unjudgeable (no header capture): 1",
		"header-policy signals: 5",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	// Old recording without header capture: unjudgeable,
	// never claimed clean or violating.
	code, out, _ = runCLI("header-policy", "../../../examples/sample-export.json")
	if code != 0 || !strings.Contains(out, "unjudgeable (no header capture): 9") ||
		!strings.Contains(out, "header-policy signals: 0") {
		t.Fatalf("old recording exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("header-policy"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestAPIKeyLeakCommand(t *testing.T) {
	code, out, _ := runCLI("api-key-leak", "../../../examples/apikeyleak-sample-export.json")
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"API-key leakage inventory",
		"key shapes: 6",
		"cross_identity_key_served",
		"public_endpoint_key_exposure",
		"key_in_error_response",
		"key_in_url_served",
		"own_key_echo",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	for _, leaked := range []string{"AKIAZZZZ", "AIzaZZZZ", "sk_live_ZZZZ", "api_key="} {
		if strings.Contains(out, leaked) {
			t.Fatalf("key value/query leaked (%q):\n%s", leaked, out)
		}
	}
	if code, _, _ := runCLI("api-key-leak"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDeserialCommand(t *testing.T) {
	code, out, _ := runCLI("deserial", "../../../examples/deserial-sample-export.json")
	if code != 0 || !strings.Contains(out, "deserialization_marker_served") ||
		!strings.Contains(out, "marker_refused") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "rO0AB") || strings.Contains(out, "stdClass") {
		t.Fatalf("marker body leaked:\n%s", out)
	}
	if code, _, _ := runCLI("deserial"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
	// The split is clean: xxe no longer reports
	// deserialization markers, deserial no longer
	// reports XML external entities.
	code, out, _ = runCLI("xxe", "../../../examples/deserial-sample-export.json")
	if code != 0 || !strings.Contains(out, "marker endpoints: 0") {
		t.Fatalf("xxe on deserial fixture exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("deserial", "../../../examples/xxe-sample-export.json")
	if code != 0 || !strings.Contains(out, "marker endpoints: 0") {
		t.Fatalf("deserial on xxe fixture exit=%d out=%s", code, out)
	}
}

func TestZombieAPICommand(t *testing.T) {
	code, out, _ := runCLI("zombie-api", "../../../examples/zombieapi-sample-export.json")
	if code != 0 || !strings.Contains(out, "zombie_deprecated_served") ||
		!strings.Contains(out, "zombie_nonprod_host_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("zombie-api"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBusinessFlowCommand(t *testing.T) {
	code, out, _ := runCLI("business-flow", "../../../examples/bizflow-sample-export.json")
	if code != 0 || !strings.Contains(out, "bizflow_client_priced") ||
		!strings.Contains(out, "bizflow_negative_quantity") ||
		!strings.Contains(out, "bizflow_step_skip") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	// Values never reach the output: no amount, no
	// coupon code, no negative literal.
	for _, leak := range []string{"4999", "WELCOME10", "-1"} {
		if strings.Contains(out, leak) {
			t.Fatalf("value leaked %q:\\n%s", leak, out)
		}
	}
	if code, _, _ := runCLI("business-flow"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPageableCommand(t *testing.T) {
	code, out, _ := runCLI("pageable", "../../../examples/pageable-sample-export.json")
	if code != 0 || !strings.Contains(out, "pageable_large_page_served") ||
		!strings.Contains(out, "pageable_deep_offset") ||
		!strings.Contains(out, "pageable_list_served_unpaged") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("pageable"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPIILeakCommand(t *testing.T) {
	code, out, _ := runCLI("pii-leak", "../../../examples/piileak-sample-export.json")
	if code != 0 || !strings.Contains(out, "piileak_secret_field") ||
		!strings.Contains(out, "piileak_pii_field") ||
		!strings.Contains(out, "piileak_pii_value_shape") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	// Values never reach the output: no email, no test
	// card number, no password hash.
	for _, leak := range []string{"alice@example.test", "4111111111111111", "deadbeef"} {
		if strings.Contains(out, leak) {
			t.Fatalf("value leaked %q:\n%s", leak, out)
		}
	}
	if code, _, _ := runCLI("pii-leak"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSearchFilterCommand(t *testing.T) {
	code, out, _ := runCLI("search-filter", "../../../examples/searchfilter-sample-export.json")
	if code != 0 || !strings.Contains(out, "searchfilter_endpoint") ||
		!strings.Contains(out, "searchfilter_deep_filter") ||
		!strings.Contains(out, "searchfilter_wildcard") ||
		!strings.Contains(out, "searchfilter_sort_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("search-filter"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBenchCommand(t *testing.T) {
	code, out, _ := runCLI("bench", "--iterations", "3", "../../../examples/adminpath-sample-export.json")
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"Signals roll-up benchmark",
		"iterations: 3",
		"exchanges per iteration: 4",
		// 4 since wave 55: bizflow now inventories the
		// invites registration flow as a quiet signal.
		"signals per iteration: 4 (2 loud)",
		"total: ",
		"per iteration: ",
		"per exchange: ",
		"Signals are not findings",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("bench output missing %q:\n%s", want, out)
		}
	}
}

func TestBenchCommandUsageErrors(t *testing.T) {
	for _, argv := range [][]string{
		{"bench"},
		{"bench", "--iterations", "0", "../../../examples/adminpath-sample-export.json"},
		{"bench", "--iterations", "abc", "../../../examples/adminpath-sample-export.json"},
		{"bench", "--bogus", "../../../examples/adminpath-sample-export.json"},
		{"bench", "../../../examples/does-not-exist.json"},
	} {
		if code, _, _ := runCLI(argv...); code != 2 {
			t.Errorf("runCLI(%v) exit=%d, want 2", argv, code)
		}
	}
}

func TestRaceGuardCommand(t *testing.T) {
	code, out, _ := runCLI("race-guard", "../../../examples/raceguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "raceguard_duplicate_success") ||
		!strings.Contains(out, "raceguard_no_idempotency_guard") ||
		!strings.Contains(out, "raceguard_refused_only") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, leak := range []string{"WELCOME10", "\"amount\""} {
		if strings.Contains(out, leak) {
			t.Fatalf("value leaked %q:\n%s", leak, out)
		}
	}
	if code, _, _ := runCLI("race-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestAmplifyCommand(t *testing.T) {
	code, out, _ := runCLI("amplify", "../../../examples/amplify-sample-export.json")
	if code != 0 || !strings.Contains(out, "amplify_large_batch") ||
		!strings.Contains(out, "amplify_sensitive_alias") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "000001") {
		t.Fatalf("OTP value leaked:\n%s", out)
	}
	if code, _, _ := runCLI("amplify"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPathNormCommand(t *testing.T) {
	code, out, _ := runCLI("path-norm", "../../../examples/pathnorm-sample-export.json")
	if code != 0 || !strings.Contains(out, "pathnorm_variant_served_canonical_refused") ||
		!strings.Contains(out, "pathnorm_variant_served") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("path-norm"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCSRFGuardCommand(t *testing.T) {
	code, out, _ := runCLI("csrf-guard", "../../../examples/csrfguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "csrf_no_defence_observed") ||
		!strings.Contains(out, "csrf_weak_cookie") ||
		!strings.Contains(out, "csrf_defence_observed") ||
		!strings.Contains(out, "csrf_unjudgeable") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("csrf-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCachePoisonCommand(t *testing.T) {
	code, out, _ := runCLI("cache-poison", "../../../examples/cachepoison-sample-export.json")
	if code != 0 || !strings.Contains(out, "cachepoison_unkeyed_cacheable") ||
		!strings.Contains(out, "cachepoison_foreign_host_reflected") ||
		!strings.Contains(out, "cachepoison_cacheable_private_shape") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "evil.example.test") {
		t.Fatalf("foreign host leaked:\n%s", out)
	}
	if code, _, _ := runCLI("cache-poison"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestHPPCommand(t *testing.T) {
	code, out, _ := runCLI("hpp", "../../../examples/hpp-sample-export.json")
	if code != 0 || !strings.Contains(out, "hpp_security_param_duplicated") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("hpp"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestGRPCGuardCommand(t *testing.T) {
	code, out, _ := runCLI("grpc-guard", "../../../examples/grpcguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "grpc_reflection_served") ||
		!strings.Contains(out, "grpc_sensitive_method_served") ||
		!strings.Contains(out, "grpc_plaintext") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("grpc-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSOAPGuardCommand(t *testing.T) {
	code, out, _ := runCLI("soap-guard", "../../../examples/soapguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "soap_wsdl_served") ||
		!strings.Contains(out, "soap_no_wssecurity") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("soap-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestRateLimitCommand(t *testing.T) {
	code, out, _ := runCLI("rate-limit", "../../../examples/ratelimit-sample-export.json")
	if code != 0 || !strings.Contains(out, "ratelimit_no_evidence_many_hits") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("rate-limit"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSessionFixCommand(t *testing.T) {
	code, out, _ := runCLI("session-fix", "../../../examples/sessionfix-sample-export.json")
	if code != 0 || !strings.Contains(out, "sessionfix_no_rotation") ||
		!strings.Contains(out, "sessionfix_id_in_url") ||
		!strings.Contains(out, "sessionfix_rotation_observed") ||
		!strings.Contains(out, "sessionfix_logout_no_clear") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "FAKESESSIONID") {
		t.Fatalf("session value leaked:\n%s", out)
	}
	if code, _, _ := runCLI("session-fix"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestInjectMarkCommand(t *testing.T) {
	code, out, _ := runCLI("inject-mark", "../../../examples/injectmark-sample-export.json")
	if code != 0 || !strings.Contains(out, "injectmark_probe_error") ||
		!strings.Contains(out, "injectmark_soft_error") ||
		!strings.Contains(out, "injectmark_operator_accepted") ||
		!strings.Contains(out, "injectmark_probe_refused") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "check the manual") {
		t.Fatalf("signature text leaked:\n%s", out)
	}
	if code, _, _ := runCLI("inject-mark"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMethodOverrideCommand(t *testing.T) {
	code, out, _ := runCLI("method-override", "../../../examples/methodoverride-sample-export.json")
	if code != 0 || !strings.Contains(out, "methodoverride_mutating_tunnel") ||
		!strings.Contains(out, "methodoverride_header_on_safe") ||
		!strings.Contains(out, "methodoverride_refused") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("method-override"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestParamTypeCommand(t *testing.T) {
	code, out, _ := runCLI("param-type", "../../../examples/paramtype-sample-export.json")
	if code != 0 || !strings.Contains(out, "paramtype_operator_object") ||
		!strings.Contains(out, "paramtype_multi_type") ||
		!strings.Contains(out, "paramtype_refused") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("param-type"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSRICommand(t *testing.T) {
	code, out, _ := runCLI("sri", "../../../examples/sri-sample-export.json")
	if code != 0 || !strings.Contains(out, "sri_script_no_integrity") ||
		!strings.Contains(out, "sri_mixed_active") ||
		!strings.Contains(out, "sri_integrity_observed") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "FAKEHASHFORFIXTURE") {
		t.Fatalf("integrity hash leaked:\n%s", out)
	}
	if code, _, _ := runCLI("sri"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestLoginFormCommand(t *testing.T) {
	code, out, _ := runCLI("login-form", "../../../examples/loginform-sample-export.json")
	if code != 0 || !strings.Contains(out, "loginform_action_downgrade") ||
		!strings.Contains(out, "loginform_password_via_get") ||
		!strings.Contains(out, "loginform_password_form") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("login-form"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestFrameGuardCommand(t *testing.T) {
	code, out, _ := runCLI("frame-guard", "../../../examples/frameguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "frameguard_cross_origin_unsandboxed") ||
		!strings.Contains(out, "frameguard_sandbox_escape_combo") ||
		!strings.Contains(out, "frameguard_sandboxed") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("frame-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestReferrerLeakCommand(t *testing.T) {
	code, out, _ := runCLI("referrer-leak", "../../../examples/referrerleak-sample-export.json")
	if code != 0 || !strings.Contains(out, "referrerleak_sensitive_url_cross_origin") ||
		!strings.Contains(out, "referrerleak_policy_unsafe") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "FAKETOKENVALUE") || strings.Contains(out, "FAKESESSIONVALUE") {
		t.Fatalf("token value leaked:\n%s", out)
	}
	if code, _, _ := runCLI("referrer-leak"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCookiePrefixCommand(t *testing.T) {
	code, out, _ := runCLI("cookie-prefix", "../../../examples/cookieprefix-sample-export.json")
	if code != 0 || !strings.Contains(out, "cookieprefix_host_violation") ||
		!strings.Contains(out, "cookieprefix_secure_violation") ||
		!strings.Contains(out, "cookieprefix_host_ok") ||
		!strings.Contains(out, "cookieprefix_case_mismatch") ||
		!strings.Contains(out, "cookieprefix_unjudgeable") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("cookie-prefix"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSmuggleGuardCommand(t *testing.T) {
	code, out, _ := runCLI("smuggle-guard", "../../../examples/smuggleguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "smuggleguard_cl_te_both_served") ||
		!strings.Contains(out, "smuggleguard_te_obfuscated_name") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("smuggle-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCSPGuardCommand(t *testing.T) {
	code, out, _ := runCLI("csp-guard", "../../../examples/cspguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "cspguard_script_unsafe_inline") ||
		!strings.Contains(out, "cspguard_missing_on_html") ||
		!strings.Contains(out, "cspguard_strong_shape") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("csp-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestIsolationGuardCommand(t *testing.T) {
	code, out, _ := runCLI("isolation-guard", "../../../examples/isolationguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "isolationguard_coop_missing") ||
		!strings.Contains(out, "isolationguard_permissions_wildcard") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("isolation-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCaptchaGuardCommand(t *testing.T) {
	code, out, _ := runCLI("captcha-guard", "../../../examples/captchaguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "captchaguard_sensitive_no_captcha") ||
		!strings.Contains(out, "captchaguard_captcha_token_replayed_shape") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("captcha-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestJSONPGuardCommand(t *testing.T) {
	code, out, _ := runCLI("jsonp-guard", "../../../examples/jsonpguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "jsonpguard_callback_javascript") ||
		!strings.Contains(out, "jsonpguard_callback_json") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("jsonp-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDOMSinkCommand(t *testing.T) {
	code, out, _ := runCLI("dom-sink", "../../../examples/domsink-sample-export.json")
	if code != 0 || !strings.Contains(out, "domsink_source_and_sink") ||
		!strings.Contains(out, "domsink_eval_family") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("dom-sink"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPostMessageGuardCommand(t *testing.T) {
	code, out, _ := runCLI("postmessage-guard", "../../../examples/postmessageguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "postmessageguard_listener_no_origin_check") ||
		!strings.Contains(out, "postmessageguard_wildcard_target") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("postmessage-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestJSLibCommand(t *testing.T) {
	code, out, _ := runCLI("js-lib", "../../../examples/jslib-sample-export.json")
	if code != 0 || !strings.Contains(out, "jslib_outdated_vulnerable") ||
		!strings.Contains(out, "jslib_eol") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("js-lib"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDirListingCommand(t *testing.T) {
	code, out, _ := runCLI("dir-listing", "../../../examples/dirlisting-sample-export.json")
	if code != 0 || !strings.Contains(out, "dirlisting_served") ||
		!strings.Contains(out, "dirlisting_parent_link") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("dir-listing"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSAMLGuardCommand(t *testing.T) {
	code, out, _ := runCLI("saml-guard", "../../../examples/samlguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "samlguard_unsigned_assertion_shape") ||
		!strings.Contains(out, "samlguard_relaystate_external") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("saml-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestOTPGuardCommand(t *testing.T) {
	code, out, _ := runCLI("otp-guard", "../../../examples/otpguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "otpguard_code_in_url") ||
		!strings.Contains(out, "otpguard_short_code_accepted") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("otp-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCSVGuardCommand(t *testing.T) {
	code, out, _ := runCLI("csv-guard", "../../../examples/csvguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "csvguard_formula_cells") ||
		!strings.Contains(out, "csvguard_export_no_formula") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("csv-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPasswordPolicyCommand(t *testing.T) {
	code, out, _ := runCLI("password-policy", "../../../examples/passwordpolicy-sample-export.json")
	if code != 0 || !strings.Contains(out, "passwordpolicy_no_minlength") ||
		!strings.Contains(out, "passwordpolicy_weak_minlength") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("password-policy"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMixedContentCommand(t *testing.T) {
	code, out, _ := runCLI("mixed-content", "../../../examples/mixedcontent-sample-export.json")
	if code != 0 || !strings.Contains(out, "mixedcontent_active_http") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("mixed-content"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestFormTransportCommand(t *testing.T) {
	code, out, _ := runCLI("form-transport", "../../../examples/formtransport-sample-export.json")
	if code != 0 || !strings.Contains(out, "formtransport_sensitive_over_http") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("form-transport"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestTargetBlankCommand(t *testing.T) {
	code, out, _ := runCLI("target-blank", "../../../examples/targetblank-sample-export.json")
	if code != 0 || !strings.Contains(out, "targetblank_cross_origin_no_rel") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("target-blank"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestIframeSandboxCommand(t *testing.T) {
	code, out, _ := runCLI("iframe-sandbox", "../../../examples/iframesandbox-sample-export.json")
	if code != 0 || !strings.Contains(out, "iframesandbox_cross_origin_unsandboxed") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("iframe-sandbox"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMetaRefreshCommand(t *testing.T) {
	code, out, _ := runCLI("meta-refresh", "../../../examples/metarefresh-sample-export.json")
	if code != 0 || !strings.Contains(out, "metarefresh_cross_origin_target") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("meta-refresh"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBaseTagCommand(t *testing.T) {
	code, out, _ := runCLI("base-tag", "../../../examples/basetag-sample-export.json")
	if code != 0 || !strings.Contains(out, "basetag_cross_origin_base") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("base-tag"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestServiceWorkerCommand(t *testing.T) {
	code, out, _ := runCLI("service-worker", "../../../examples/serviceworker-sample-export.json")
	if code != 0 || !strings.Contains(out, "serviceworker_http_script") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("service-worker"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebManifestCommand(t *testing.T) {
	code, out, _ := runCLI("web-manifest", "../../../examples/webmanifest-sample-export.json")
	if code != 0 || !strings.Contains(out, "webmanifest_cross_origin_start_url") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("web-manifest"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestAutocompleteGuardCommand(t *testing.T) {
	code, out, _ := runCLI("autocomplete-guard", "../../../examples/autocompleteguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "autocompleteguard_sensitive_via_get") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("autocomplete-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDownloadGuardCommand(t *testing.T) {
	code, out, _ := runCLI("download-guard", "../../../examples/downloadguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "downloadguard_attachment_like_no_disposition") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("download-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestContentTypeGuardCommand(t *testing.T) {
	code, out, _ := runCLI("content-type-guard", "../../../examples/contenttypeguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "contenttypeguard_html_body_non_html_type") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("content-type-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCharsetGuardCommand(t *testing.T) {
	code, out, _ := runCLI("charset-guard", "../../../examples/charsetguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "charsetguard_dangerous_charset") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("charset-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPingGuardCommand(t *testing.T) {
	code, out, _ := runCLI("ping-guard", "../../../examples/pingguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "pingguard_ping_downgrade") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("ping-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWorkerGuardCommand(t *testing.T) {
	code, out, _ := runCLI("worker-guard", "../../../examples/workerguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "workerguard_http_script") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("worker-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSVGGuardCommand(t *testing.T) {
	code, out, _ := runCLI("svg-guard", "../../../examples/svgguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "svgguard_event_handler") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("svg-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestEventHandlerCommand(t *testing.T) {
	code, out, _ := runCLI("event-handler", "../../../examples/eventhandler-sample-export.json")
	if code != 0 || !strings.Contains(out, "eventhandler_dangerous_handler") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("event-handler"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestStyleGuardCommand(t *testing.T) {
	code, out, _ := runCLI("style-guard", "../../../examples/styleguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "styleguard_http_import") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("style-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestImportMapGuardCommand(t *testing.T) {
	code, out, _ := runCLI("import-map", "../../../examples/importmapguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "importmapguard_http_target") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("import-map"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSpeculationGuardCommand(t *testing.T) {
	code, out, _ := runCLI("speculation-rules", "../../../examples/speculationguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "speculationguard_cross_origin_prerender") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("speculation-rules"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestRelGuardCommand(t *testing.T) {
	code, out, _ := runCLI("rel-guard", "../../../examples/relguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "relguard_http_code_preload") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("rel-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestFontGuardCommand(t *testing.T) {
	code, out, _ := runCLI("font-guard", "../../../examples/fontguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "fontguard_http_font") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("font-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMediaGuardCommand(t *testing.T) {
	code, out, _ := runCLI("media-guard", "../../../examples/mediaguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "mediaguard_http_media_source") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("media-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestStorageGuardCommand(t *testing.T) {
	code, out, _ := runCLI("storage-guard", "../../../examples/storageguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "storageguard_local_sensitive_key") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("storage-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDeviceGuardCommand(t *testing.T) {
	code, out, _ := runCLI("device-guard", "../../../examples/deviceguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "deviceguard_insecure_context_api") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("device-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestClipboardGuardCommand(t *testing.T) {
	code, out, _ := runCLI("clipboard-guard", "../../../examples/clipboardguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "clipboardguard_write_sensitive_source") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("clipboard-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebRTCGuardCommand(t *testing.T) {
	code, out, _ := runCLI("webrtc-guard", "../../../examples/webrtcguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "webrtcguard_turn_credentials") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("webrtc-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCSPReportGuardCommand(t *testing.T) {
	code, out, _ := runCLI("csp-report", "../../../examples/cspreportguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "cspreport_http_endpoint") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("csp-report"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestTrustTypesGuardCommand(t *testing.T) {
	code, out, _ := runCLI("trusted-types", "../../../examples/trusttypesguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "trusttypes_wildcard_policy") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("trusted-types"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDocumentDomainCommand(t *testing.T) {
	code, out, _ := runCLI("document-domain", "../../../examples/documentdomain-sample-export.json")
	if code != 0 || !strings.Contains(out, "documentdomain_assignment") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("document-domain"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWindowOpenGuardCommand(t *testing.T) {
	code, out, _ := runCLI("window-open", "../../../examples/windowopenguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "windowopen_cross_origin_no_noopener") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("window-open"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestLocationGuardCommand(t *testing.T) {
	code, out, _ := runCLI("location-guard", "../../../examples/locationguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "locationguard_script_scheme") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("location-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestFetchGuardCommand(t *testing.T) {
	code, out, _ := runCLI("fetch-guard", "../../../examples/fetchguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "fetchguard_credentialed_cross_origin") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("fetch-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestXHRGuardCommand(t *testing.T) {
	code, out, _ := runCLI("xhr-guard", "../../../examples/xhrguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "xhrguard_credentialed_cross_origin") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("xhr-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBeaconGuardCommand(t *testing.T) {
	code, out, _ := runCLI("beacon-guard", "../../../examples/beaconguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "beaconguard_http_downgrade") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("beacon-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestEventSourceGuardCommand(t *testing.T) {
	code, out, _ := runCLI("eventsource-guard", "../../../examples/eventsourceguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "eventsourceguard_credentialed_cross_origin") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("eventsource-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestHistoryGuardCommand(t *testing.T) {
	code, out, _ := runCLI("history-guard", "../../../examples/historyguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "historyguard_cross_origin_url") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("history-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestNotificationGuardCommand(t *testing.T) {
	code, out, _ := runCLI("notification-guard", "../../../examples/notificationguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "notificationguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("notification-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPaymentGuardCommand(t *testing.T) {
	code, out, _ := runCLI("payment-guard", "../../../examples/paymentguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "paymentguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("payment-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCredentialGuardCommand(t *testing.T) {
	code, out, _ := runCLI("credential-guard", "../../../examples/credentialguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "credentialguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("credential-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestUsbGuardCommand(t *testing.T) {
	code, out, _ := runCLI("usb-guard", "../../../examples/usbguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "usbguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("usb-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSerialGuardCommand(t *testing.T) {
	code, out, _ := runCLI("serial-guard", "../../../examples/serialguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "serialguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("serial-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestFilePickerGuardCommand(t *testing.T) {
	code, out, _ := runCLI("file-picker-guard", "../../../examples/filepickerguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "filepickerguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("file-picker-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWakeLockGuardCommand(t *testing.T) {
	code, out, _ := runCLI("wake-lock-guard", "../../../examples/wakelockguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "wakelockguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("wake-lock-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestShareGuardCommand(t *testing.T) {
	code, out, _ := runCLI("share-guard", "../../../examples/shareguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "shareguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("share-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBatteryGuardCommand(t *testing.T) {
	code, out, _ := runCLI("battery-guard", "../../../examples/batteryguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "batteryguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("battery-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestIdleGuardCommand(t *testing.T) {
	code, out, _ := runCLI("idle-guard", "../../../examples/idleguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "idleguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("idle-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestContactsGuardCommand(t *testing.T) {
	code, out, _ := runCLI("contacts-guard", "../../../examples/contactsguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "contactsguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("contacts-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPresentationGuardCommand(t *testing.T) {
	code, out, _ := runCLI("presentation-guard", "../../../examples/presentationguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "presentationguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("presentation-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPipGuardCommand(t *testing.T) {
	code, out, _ := runCLI("pip-guard", "../../../examples/pipguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "pipguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("pip-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestFullscreenGuardCommand(t *testing.T) {
	code, out, _ := runCLI("fullscreen-guard", "../../../examples/screenguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "screenguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("fullscreen-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPointerLockGuardCommand(t *testing.T) {
	code, out, _ := runCLI("pointer-lock-guard", "../../../examples/pointerlockguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "pointerlockguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("pointer-lock-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestProtocolHandlerGuardCommand(t *testing.T) {
	code, out, _ := runCLI("protocol-handler-guard", "../../../examples/protocolhandlerguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "protocolhandlerguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("protocol-handler-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMidiGuardCommand(t *testing.T) {
	code, out, _ := runCLI("midi-guard", "../../../examples/midiguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "midiguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("midi-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestHidGuardCommand(t *testing.T) {
	code, out, _ := runCLI("hid-guard", "../../../examples/hidguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "hidguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("hid-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestNfcGuardCommand(t *testing.T) {
	code, out, _ := runCLI("nfc-guard", "../../../examples/nfcguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "nfcguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("nfc-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSensorGuardCommand(t *testing.T) {
	code, out, _ := runCLI("sensor-guard", "../../../examples/sensorguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "sensorguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("sensor-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestSpeechGuardCommand(t *testing.T) {
	code, out, _ := runCLI("speech-guard", "../../../examples/speechguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "speechguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("speech-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestGamepadGuardCommand(t *testing.T) {
	code, out, _ := runCLI("gamepad-guard", "../../../examples/gamepadguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "gamepadguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("gamepad-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestAudioGuardCommand(t *testing.T) {
	code, out, _ := runCLI("audio-guard", "../../../examples/audioguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "audioguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("audio-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestVibrateGuardCommand(t *testing.T) {
	code, out, _ := runCLI("vibrate-guard", "../../../examples/vibrateguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "vibrateguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("vibrate-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestKeyboardGuardCommand(t *testing.T) {
	code, out, _ := runCLI("keyboard-guard", "../../../examples/keyboardguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "keyboardguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("keyboard-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebLocksGuardCommand(t *testing.T) {
	code, out, _ := runCLI("web-locks-guard", "../../../examples/locksguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "locksguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("web-locks-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBroadcastGuardCommand(t *testing.T) {
	code, out, _ := runCLI("broadcast-guard", "../../../examples/broadcastguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "broadcastguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("broadcast-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestPushGuardCommand(t *testing.T) {
	code, out, _ := runCLI("push-guard", "../../../examples/pushguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "pushguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("push-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBackgroundSyncGuardCommand(t *testing.T) {
	code, out, _ := runCLI("background-sync-guard", "../../../examples/syncguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "syncguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("background-sync-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebtransportGuardCommand(t *testing.T) {
	code, out, _ := runCLI("webtransport-guard", "../../../examples/webtransportguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "webtransportguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("webtransport-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebcodecsGuardCommand(t *testing.T) {
	code, out, _ := runCLI("webcodecs-guard", "../../../examples/webcodecsguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "webcodecsguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("webcodecs-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebgpuGuardCommand(t *testing.T) {
	code, out, _ := runCLI("webgpu-guard", "../../../examples/webgpuguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "webgpuguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("webgpu-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebnnGuardCommand(t *testing.T) {
	code, out, _ := runCLI("webnn-guard", "../../../examples/webnnguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "webnnguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("webnn-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBluetoothGuardCommand(t *testing.T) {
	code, out, _ := runCLI("bluetooth-guard", "../../../examples/bluetoothguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "bluetoothguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("bluetooth-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestGeolocationGuardCommand(t *testing.T) {
	code, out, _ := runCLI("geolocation-guard", "../../../examples/geolocationguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "geolocationguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("geolocation-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMotionGuardCommand(t *testing.T) {
	code, out, _ := runCLI("motion-guard", "../../../examples/motionguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "motionguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("motion-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestIndexeddbGuardCommand(t *testing.T) {
	code, out, _ := runCLI("indexeddb-guard", "../../../examples/indexeddbguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "indexeddbguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("indexeddb-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestCacheStorageGuardCommand(t *testing.T) {
	code, out, _ := runCLI("cache-storage-guard", "../../../examples/cachestorageguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "cachestorageguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("cache-storage-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestOpfsGuardCommand(t *testing.T) {
	code, out, _ := runCLI("opfs-guard", "../../../examples/opfsguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "opfsguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("opfs-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestMediaRecorderGuardCommand(t *testing.T) {
	code, out, _ := runCLI("media-recorder-guard", "../../../examples/mediarecorderguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "mediarecorderguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("media-recorder-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestDisplayMediaGuardCommand(t *testing.T) {
	code, out, _ := runCLI("display-media-guard", "../../../examples/displaymediaguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "displaymediaguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("display-media-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestWebauthnGuardCommand(t *testing.T) {
	code, out, _ := runCLI("webauthn-guard", "../../../examples/webauthnguard-sample-export.json")
	if code != 0 || !strings.Contains(out, "webauthnguard_insecure_context") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("webauthn-guard"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}
