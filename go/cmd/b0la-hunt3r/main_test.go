package main

import (
	"bytes"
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
