package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session,
// round 3: the main package's remaining reachable
// branches — legacy arg rejection, SARIF write
// error, loadExports nil in three commands,
// exposure's unschematised-operation and
// declared-sensitive rendering, spec-security's
// dangling reference, jwt-claims' missing alg,
// grants' unscoped object, secondpath's 207, and
// record's login failure. Two branches stay
// uncovered by design and are noted here, not
// faked: main() itself (the test harness calls
// run() directly) and cmdLogin's manager.Add
// error (ParseLoginFlows already rejects the only
// two Add failures — duplicate labels and invalid
// flows — before Add is ever called).

func writeMainTemp(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLegacyMainUnrecognisedArgument(t *testing.T) {
	code, _, errOut := runCLI("-bogus")
	if code != 2 || !strings.Contains(errOut, "unrecognised argument: -bogus") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

func TestAnalyzeSarifWriteError(t *testing.T) {
	export := writeMainTemp(t, "benign.json", `[{"identity_label": "alice", "method": "GET", "url": "https://api.example.test/v1/docs", "status": 200, "request_body": "", "response_body": "{\"title\": \"a\"}"}]`)
	code, _, errOut := runCLI("analyze", "--sarif", filepath.Join(t.TempDir(), "no-dir", "out.sarif"), export)
	if code != 2 || !strings.Contains(errOut, "cannot write SARIF report") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

func TestLoadExportsNilBranches(t *testing.T) {
	spec := writeMainTemp(t, "spec.json", `{"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}}`)
	missing := filepath.Join(t.TempDir(), "nope.json")
	for _, cmd := range []string{"coverage", "bulk", "actionlevel"} {
		code, _, errOut := runCLI(cmd, "--spec", spec, missing)
		if code != 2 {
			t.Fatalf("%s: exit = %d, want 2 (stderr = %q)", cmd, code, errOut)
		}
	}
}

func TestExposureUnschematisedAndDeclared(t *testing.T) {
	spec := writeMainTemp(t, "spec.json", `{
		"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
		"paths": {
			"/api/users": {"get": {"operationId": "users", "responses": {"200": {"description": "ok"}}}},
			"/api/profile": {"get": {"operationId": "profile", "responses": {"200": {"content": {"application/json": {"schema": {"type": "object", "properties": {"id": {"type": "integer"}, "token": {"type": "string"}}}}}}}}}
		}
	}`)
	export := writeMainTemp(t, "exp.json", `[
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:8888/api/users", "status": 200, "request_body": "", "response_body": "{\"id\": 1, \"role\": \"admin\"}"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:8888/api/profile", "status": 200, "request_body": "", "response_body": "{\"id\": 1, \"token\": \"abc\"}"}
	]`)
	code, out, errOut := runCLI("exposure", "--spec", spec, export)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "operations without a declared response schema: 1") || !strings.Contains(out, "GET /api/users") {
		t.Fatalf("stdout = %q, want the unschematised operation listed", out)
	}
	if !strings.Contains(out, "[sensitive_field] GET /api/profile token (declared;") {
		t.Fatalf("stdout = %q, want the declared sensitive finding", out)
	}
}

func TestSpecSecurityDanglingScheme(t *testing.T) {
	spec := writeMainTemp(t, "spec.json", `{
		"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
		"paths": {"/api/users": {"get": {"operationId": "users", "security": [{"MissingScheme": []}], "responses": {"200": {"description": "ok"}}}}}
	}`)
	code, out, errOut := runCLI("spec-security", "--spec", spec)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "dangling scheme references: MissingScheme") {
		t.Fatalf("stdout = %q, want the dangling scheme listed", out)
	}
}

func TestJwtClaimsNoAlgorithm(t *testing.T) {
	b64 := func(v map[string]any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(base64.URLEncoding.EncodeToString(raw), "=")
	}
	token := b64(map[string]any{"typ": "JWT"}) + "." + b64(map[string]any{"sub": "6"}) + ".sig"
	ids := writeMainTemp(t, "identities.yaml", "identities:\n  - label: alice\n    auth_headers:\n      Authorization: Bearer "+token+"\n  - label: bob\n    auth_headers:\n      Authorization: Bearer <redacted>\n")
	code, out, errOut := runCLI("jwt-claims", ids)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "alice: alg (none)") {
		t.Fatalf("stdout = %q, want alg (none)", out)
	}
}

func TestGrantsUnscopedObject(t *testing.T) {
	export := writeMainTemp(t, "exp.json", `[{"identity_label": "alice", "method": "POST", "url": "http://127.0.0.1:8888/api/digest/subscribe", "status": 200, "request_body": "{\"frequency\": \"daily\"}", "response_body": "{\"id\": 7}"}]`)
	code, out, errOut := runCLI("grants", export)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "(unscoped)") {
		t.Fatalf("stdout = %q, want the unscoped object label", out)
	}
}

func TestSecondpathPartialSuccess(t *testing.T) {
	export := writeMainTemp(t, "exp.json", `[
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:3000/api/documents/123", "status": 200, "request_body": "", "response_body": "{\"id\": 123}"},
		{"identity_label": "alice", "method": "POST", "url": "http://127.0.0.1:3000/api/documents/batch", "status": 207, "request_body": "{\"ids\": [123, 124, 125]}", "response_body": "{}"}
	]`)
	code, out, errOut := runCLI("secondpath", export)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "207 observed") {
		t.Fatalf("stdout = %q, want the 207 note", out)
	}
}

func TestRecordLoginFails(t *testing.T) {
	dir := t.TempDir()
	flows := filepath.Join(dir, "flows.yaml")
	flowsText := "flows:\n" +
		"  - label: alice\n    login_url: http://127.0.0.1:1/login\n    token_json_path: token\n    header_name: Authorization\n" +
		"  - label: bob\n    login_url: http://127.0.0.1:1/login\n    token_json_path: token\n    header_name: Authorization\n"
	if err := os.WriteFile(flows, []byte(flowsText), 0o644); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(dir, "creds.yaml")
	credsText := "credentials:\n  alice:\n    email: alice@lab.local\n    password: secret\n  bob:\n    email: bob@lab.local\n    password: secret\n"
	if err := os.WriteFile(creds, []byte(credsText), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("record", "--flows", flows, "--creds", creds, "--out-dir", filepath.Join(dir, "out"), "http://127.0.0.1:8888/api/docs")
	if code != 1 || !strings.Contains(errOut, "ERROR: login failed") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

// Round 3b: calibrate's Analyze error (a truth id
// reused with different content) surfaces in both
// cmdCalibrate and cmdSignals' --calibration path;
// cmdSignals' --json dedup fires on two identical
// signals; signals --spec prints the spec-side line;
// bench rejects iterations 0. The json.MarshalIndent
// error in cmdSignals' --json path stays uncovered
// by design — a plain struct of strings/ints cannot
// fail to encode.
func TestCalibrateConflictingTruth(t *testing.T) {
	dir := t.TempDir()
	truth := filepath.Join(dir, "truth.json")
	// Same case id, different content.
	if err := os.WriteFile(truth, []byte(`{"schema_version": 1, "cases": [
		{"id": "c1", "module": "fieldvis", "subject": "GET /api/users", "expected_verdict": "fieldvis_sensitive_undeclared", "expected": "signal"},
		{"id": "c1", "module": "fieldvis", "subject": "GET /api/orders", "expected_verdict": "fieldvis_sensitive_undeclared", "expected": "signal"}
	]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	signals := filepath.Join(dir, "signals.json")
	if err := os.WriteFile(signals, []byte(`{"schema_version": 1, "signals": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("calibrate", truth, signals)
	if code != 2 || !strings.Contains(errOut, "ground-truth id is reused") {
		t.Fatalf("calibrate: exit = %d, stderr = %q", code, errOut)
	}
	export := writeMainTemp(t, "benign.json", `[{"identity_label": "alice", "method": "GET", "url": "https://api.example.test/v1/docs", "status": 200, "request_body": "", "response_body": "{\"title\": \"a\"}"}]`)
	// The --calibration block only runs when --html
	// is also given (it feeds the HTML report).
	code, _, errOut = runCLI("signals", "--calibration", "lab="+truth+":"+signals, "--html", filepath.Join(dir, "out.html"), export)
	if code != 2 || !strings.Contains(errOut, "ground-truth id is reused") {
		t.Fatalf("signals --calibration: exit = %d, stderr = %q", code, errOut)
	}
}

func TestSignalsJsonDedupAndSpec(t *testing.T) {
	// Two identical unpaged-list exchanges produce
	// the same pageable signal twice; --json dedups
	// them to one entry.
	export := writeMainTemp(t, "exp.json", `[
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:8888/api/posts", "status": 200, "request_body": "", "response_body": "[{\"id\": 1}, {\"id\": 2}, {\"id\": 3}, {\"id\": 4}, {\"id\": 5}, {\"id\": 6}, {\"id\": 7}, {\"id\": 8}, {\"id\": 9}, {\"id\": 10}, {\"id\": 11}]"},
		{"identity_label": "alice", "method": "GET", "url": "http://127.0.0.1:8888/api/posts", "status": 200, "request_body": "", "response_body": "[{\"id\": 1}, {\"id\": 2}, {\"id\": 3}, {\"id\": 4}, {\"id\": 5}, {\"id\": 6}, {\"id\": 7}, {\"id\": 8}, {\"id\": 9}, {\"id\": 10}, {\"id\": 11}]"}
	]`)
	code, out, errOut := runCLI("signals", "--json", export)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	// One deduped pageable signal, not two.
	if strings.Count(out, `"module": "pageable"`) != 1 {
		t.Fatalf("stdout = %q, want exactly one pageable signal", out)
	}
	// With a spec, the spec-side line prints.
	spec := writeMainTemp(t, "spec.json", `{"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}}`)
	code, out, errOut = runCLI("signals", "--spec", spec, export)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "spec-side inventories included: shadow, bulk") {
		t.Fatalf("stdout = %q, want the spec-side line", out)
	}
}

func TestBenchRejectsZeroIterations(t *testing.T) {
	export := writeMainTemp(t, "benign.json", `[{"identity_label": "alice", "method": "GET", "url": "https://api.example.test/v1/docs", "status": 200, "request_body": "", "response_body": "{\"title\": \"a\"}"}]`)
	code, _, errOut := runCLI("bench", "--iterations", "0", export)
	if code != 2 || !strings.Contains(errOut, "iterations must be between") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

// Round 3c: the login/record error paths, which need a
// working login server. The fake server answers both
// identities' POST /login with a token and serves one
// seed page for record. (The remaining main branches
// stay uncovered by design: main() itself, the
// cmdSignals --json MarshalIndent error — plain
// structs cannot fail to encode — and cmdLogin's
// manager.Add error, which ParseLoginFlows already
// rejects before Add is called.)
func fakeLoginServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			raw, _ := io.ReadAll(r.Body)
			var creds map[string]string
			_ = json.Unmarshal(raw, &creds)
			if (creds["email"] != "alice@lab.local" && creds["email"] != "bob@lab.local") || creds["password"] != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"token": "jwt-%s"}`, creds["email"])
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"title": "a"}`))
	}))
	return server, server.URL
}

func writeLoginFiles(t *testing.T, dir, serverURL string) (string, string) {
	t.Helper()
	flows := filepath.Join(dir, "flows.yaml")
	flowsText := "flows:\n" +
		"  - label: alice\n    login_url: " + serverURL + "/login\n    token_json_path: token\n    header_name: Authorization\n" +
		"  - label: bob\n    login_url: " + serverURL + "/login\n    token_json_path: token\n    header_name: Authorization\n"
	if err := os.WriteFile(flows, []byte(flowsText), 0o644); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(dir, "creds.yaml")
	credsText := "credentials:\n  alice:\n    email: alice@lab.local\n    password: secret\n  bob:\n    email: bob@lab.local\n    password: secret\n"
	if err := os.WriteFile(creds, []byte(credsText), 0o644); err != nil {
		t.Fatal(err)
	}
	return flows, creds
}

func TestLoginWriteIdentitiesError(t *testing.T) {
	server, serverURL := fakeLoginServer(t)
	defer server.Close()
	dir := t.TempDir()
	flows, creds := writeLoginFiles(t, dir, serverURL)
	code, _, errOut := runCLI("login", "--flows", flows, "--creds", creds, "--out", filepath.Join(dir, "no-dir", "identities.yaml"))
	if code != 1 || !strings.Contains(errOut, "cannot write identities file") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

func TestRecordMkdirError(t *testing.T) {
	server, serverURL := fakeLoginServer(t)
	defer server.Close()
	dir := t.TempDir()
	flows, creds := writeLoginFiles(t, dir, serverURL)
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("record", "--flows", flows, "--creds", creds, "--out-dir", filepath.Join(blocker, "out"), serverURL+"/api/docs")
	if code != 1 || !strings.Contains(errOut, "cannot create out directory") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

func TestRecordDumpError(t *testing.T) {
	server, serverURL := fakeLoginServer(t)
	defer server.Close()
	dir := t.TempDir()
	flows, creds := writeLoginFiles(t, dir, serverURL)
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(filepath.Join(outDir, "alice.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("record", "--flows", flows, "--creds", creds, "--out-dir", outDir, serverURL+"/api/docs")
	if code != 1 || !strings.Contains(errOut, "cannot write export") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

// Coverage hardening (2026-12-12 extra): shadow with no
// shadow routes prints the none line and zombie rows.
func TestShadowNoneAndZombie(t *testing.T) {
	code, out, _ := runCLI("shadow", "--spec",
		"../../../examples/shadow-sample-spec.json",
		"../../../examples/sample-export.json")
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if !strings.Contains(out, "zombie") && !strings.Contains(out, "none:") {
		t.Fatalf("shadow output missing zombie/none:\n%s", out)
	}
}

// Bench error branches (2026-12-12 extra hardening):
// bad iterations, missing export, empty export, bad spec.
func TestBenchErrorBranches(t *testing.T) {
	if code, _, _ := runCLI("bench", "--iterations", "0",
		"../../../examples/sample-export.json"); code != 2 {
		t.Fatalf("iterations 0 exit=%d", code)
	}
	if code, _, _ := runCLI("bench", "--iterations", "abc",
		"../../../examples/sample-export.json"); code != 2 {
		t.Fatalf("iterations abc exit=%d", code)
	}
	if code, _, _ := runCLI("bench", "../../../examples/no-such-export.json"); code != 2 {
		t.Fatalf("missing export exit=%d", code)
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("bench", empty); code != 2 {
		t.Fatalf("empty export exit=%d", code)
	}
	if code, _, _ := runCLI("bench", "--spec", "../../../examples/no-such-spec.json",
		"../../../examples/sample-export.json"); code != 2 {
		t.Fatalf("bad spec exit=%d", code)
	}
	code, out, _ := runCLI("bench", "--iterations", "2",
		"../../../examples/cookieprefix-sample-export.json")
	if code != 0 || !strings.Contains(out, "per exchange") {
		t.Fatalf("bench cookieprefix exit=%d out=%s", code, out)
	}
}
