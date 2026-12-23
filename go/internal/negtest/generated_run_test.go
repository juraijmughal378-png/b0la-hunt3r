package negtest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The generated artefacts are only worth shipping if they
// actually run and actually catch a regression. These tests
// execute both the generated Go test file and the generated
// shell script against a local httptest server in two modes:
// enforced (owner 200 + canary, attacker 404, anonymous 401)
// must pass, and vulnerable (attacker also gets 200 + canary)
// must fail. Generation itself stays offline; only the
// generated suite talks to the test server.

const (
	runCanary       = "CANARY-OWNER-ONLY-7f3a"
	runOwnerToken   = "owner-test-token"
	runAttackToken  = "attacker-test-token"
	runChecksPerRun = 16 // 3 cases x 5 checks + owner-canary-present on the GET case (lane G)
)

func runFindings() []Finding {
	return []Finding{
		{Method: "GET", URLTemplate: "/api/v1/orders/{id}", ObjectID: "ord-1001", Owner: "alice", Attacker: "bob"},
		{Method: "HEAD", URLTemplate: "/api/v1/orders/{id}", ObjectID: "ord-1001", Owner: "alice", Attacker: "bob"},
		{Method: "PUT", URLTemplate: "/api/v1/profile/{id}", ObjectID: "user-7", Owner: "alice", Attacker: "bob",
			RequestBody: `{"display_name":"alice"}`},
	}
}

func runServer(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + runOwnerToken:
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, `{"id":"ord-1001","note":%q}`, runCanary)
		case "Bearer " + runAttackToken:
			if vulnerable {
				// The BOLA regression: cross-identity read
				// succeeds and leaks the canary.
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, `{"id":"ord-1001","note":%q}`, runCanary)
			} else {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error":"not found"}`)
			}
		default:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runEnv(baseURL string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		DefaultBaseURLEnv + "=" + baseURL,
		"BOLA_NEGTEST_TOKEN_ALICE=" + runOwnerToken,
		"BOLA_NEGTEST_TOKEN_BOB=" + runAttackToken,
		"BOLA_NEGTEST_CANARY_GET_API_V1_ORDERS_ID=" + runCanary,
		"BOLA_NEGTEST_CANARY_HEAD_API_V1_ORDERS_ID=" + runCanary,
		"BOLA_NEGTEST_CANARY_PUT_API_V1_PROFILE_ID=" + runCanary,
	}
}

func TestGeneratedGoTestRuns(t *testing.T) {
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		var lookErr error
		goBin, lookErr = exec.LookPath("go")
		if lookErr != nil {
			t.Skip("no go toolchain available to run the generated test")
		}
	}
	suite := mustGenerate(t, runFindings(), Options{})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module example.com/negtestgen\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, GoTestFilename), []byte(suite.GoTest), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(baseURL string, extraEnv []string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		// -vet=off: the artefact is already parse-checked via
		// go/format at generation time; this run proves it
		// executes and catches the regression. The shared
		// build cache (via HOME) keeps the nested run fast.
		cmd := exec.CommandContext(ctx, goBin, "test", "-vet=off", "-run", "TestNegativeAuthorization", "-count=1", "-v", ".")
		cmd.Dir = dir
		cmd.Env = append(runEnv(baseURL), "GOPROXY=off", "GOFLAGS=-mod=mod")
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	enforced := runServer(t, false)
	out, err := run(enforced.URL, nil)
	if err != nil {
		t.Fatalf("generated Go test failed against an enforced server: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--- PASS: TestNegativeAuthorization") {
		t.Errorf("generated Go test output missing PASS:\n%s", out)
	}

	vulnerable := runServer(t, true)
	out, err = run(vulnerable.URL, nil)
	if err == nil {
		t.Fatalf("generated Go test PASSED against a vulnerable server; it would not catch the regression:\n%s", out)
	}
	if !strings.Contains(out, "cross-identity") || !strings.Contains(out, "BOLA regression") {
		t.Errorf("vulnerable run should name the cross-identity regression:\n%s", out)
	}
	if strings.Contains(out, runCanary) {
		t.Error("generated Go test printed the leaked canary value into its output")
	}

	// Missing token env must fail, never skip.
	out, err = run(enforced.URL, []string{"BOLA_NEGTEST_TOKEN_BOB="})
	if err == nil {
		t.Fatalf("generated Go test passed with a missing attacker token:\n%s", out)
	}
	if !strings.Contains(out, "refusing to pass vacuously") {
		t.Errorf("missing-token run should explain the vacuous-pass refusal:\n%s", out)
	}
}

func TestGeneratedShellScriptRuns(t *testing.T) {
	shBin, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX sh available")
	}
	suite := mustGenerate(t, runFindings(), Options{})
	dir := t.TempDir()
	script := filepath.Join(dir, ShellFilename)
	if err := os.WriteFile(script, []byte(suite.ShellScript), 0o755); err != nil {
		t.Fatal(err)
	}
	// Syntax check first: a generated script that does not
	// even parse must fail here, not in a client's CI.
	if out, err := exec.Command(shBin, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("generated shell script fails sh -n: %v\n%s", err, out)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available to execute the generated script")
	}

	run := func(baseURL string, extraEnv []string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, shBin, script)
		cmd.Env = append(runEnv(baseURL), extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	enforced := runServer(t, false)
	out, err := run(enforced.URL, nil)
	if err != nil {
		t.Fatalf("generated shell script failed against an enforced server: %v\n%s", err, out)
	}
	want := fmt.Sprintf("negative authorization: %d/%d checks passed", runChecksPerRun, runChecksPerRun)
	if !strings.Contains(out, want) {
		t.Errorf("shell output missing %q:\n%s", want, out)
	}

	vulnerable := runServer(t, true)
	out, err = run(vulnerable.URL, nil)
	if err == nil {
		t.Fatalf("generated shell script PASSED against a vulnerable server:\n%s", out)
	}
	if !strings.Contains(out, "FAIL get-api-v1-orders-id cross-identity") {
		t.Errorf("vulnerable shell run should name the failing case:\n%s", out)
	}
	if strings.Contains(out, runCanary) {
		t.Error("generated shell script printed the leaked canary value into its output")
	}

	out, err = run(enforced.URL, []string{"BOLA_NEGTEST_TOKEN_ALICE="})
	if err == nil {
		t.Fatalf("generated shell script passed with a missing owner token:\n%s", out)
	}
}
