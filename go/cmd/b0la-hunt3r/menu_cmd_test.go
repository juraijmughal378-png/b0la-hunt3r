package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests for the menu command (CLI 198, menu_cmd.go), which had no
// coverage. All routing exercised here is offline: [1]/[2]/[9]
// read local temp files, [3]-[7] print the target subcommand's
// usage, [8] is About, [0] exits.

func runMenu(input string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cmdMenuIO(strings.NewReader(input), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// runMenuTimeout fails the test instead of hanging the suite if
// the menu ever loops or blocks on exhausted stdin.
func runMenuTimeout(t *testing.T, input string) (int, string, string) {
	t.Helper()
	type result struct {
		code     int
		out, err string
	}
	done := make(chan result, 1)
	go func() {
		code, out, errOut := runMenu(input)
		done <- result{code, out, errOut}
	}()
	select {
	case r := <-done:
		return r.code, r.out, r.err
	case <-time.After(5 * time.Second):
		t.Fatalf("menu hung on input %q", input)
		return 0, "", ""
	}
}

func TestMenuBannerAndOptions(t *testing.T) {
	code, out, errOut := runMenu("0\n")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	for _, want := range []string{
		"B0LA-HUNT3R — verification-first BOLA agent",
		"Coded by Juraij Sadaqat (Dr4g0n J)",
		"Select an option:",
		"[1] Analyze recordings",
		"[2] Validate config",
		"[3] Replay cross-identity",
		"[4] Report",
		"[5] Coverage",
		"[6] Exposure",
		"[7] Signals",
		"[8] About",
		"[9] Permutation plan (permplan)",
		"[10] Permutation coverage (perm-coverage)",
		"[11] Permutation diff (perm-diff)",
		"[0] Exit",
		"Enter your choice: ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("menu output missing %q:\n%s", want, out)
		}
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	// Colourful bold output is the operator preference: every
	// banner/option line carries a bold colour and a reset.
	if !strings.Contains(out, "\033[1m") || !strings.Contains(out, "\033[0m") {
		t.Errorf("menu output missing bold ANSI colour:\n%q", out)
	}
}

func TestMenuExitChoice(t *testing.T) {
	// Includes surrounding whitespace and a final choice with no
	// trailing newline (EOF right after the digit).
	for _, input := range []string{"0\n", "  0  \n", "0"} {
		code, out, errOut := runMenuTimeout(t, input)
		if code != 0 {
			t.Errorf("input %q: exit = %d, want 0 (stderr: %s)", input, code, errOut)
		}
		if strings.Contains(out, "Invalid choice") {
			t.Errorf("input %q: unexpected invalid-choice message:\n%s", input, out)
		}
	}
}

func TestMenuInvalidChoice(t *testing.T) {
	for _, input := range []string{"16\n", "-1\n", "x\n", "\n", "  \n"} {
		code, out, _ := runMenu(input)
		if code != 1 {
			t.Errorf("input %q: exit = %d, want 1", input, code)
		}
		if !strings.Contains(out, "Invalid choice. Please enter 1 to 15 (0 to exit).") {
			t.Errorf("input %q: missing invalid-choice message:\n%s", input, out)
		}
	}
}

func TestMenuEOFDoesNotHang(t *testing.T) {
	// Immediate EOF: empty choice, single-shot menu reports it as
	// invalid and exits 1 — no re-prompt loop, no panic.
	code, out, _ := runMenuTimeout(t, "")
	if code != 1 {
		t.Fatalf("EOF exit = %d, want 1", code)
	}
	if !strings.Contains(out, "Invalid choice") {
		t.Fatalf("EOF output missing invalid-choice message:\n%s", out)
	}

	// EOF at the follow-up prompt: the empty path is handed to the
	// routed command, which fails cleanly with exit 2.
	code, out, errOut := runMenuTimeout(t, "1\n")
	if code != 2 {
		t.Fatalf("[1] then EOF exit = %d, want 2 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Export file: ") {
		t.Fatalf("[1] output missing export prompt:\n%s", out)
	}
	if !strings.Contains(errOut, "ERROR: cannot read export") {
		t.Fatalf("[1] then EOF stderr = %q, want cannot-read-export error", errOut)
	}

	code, out, errOut = runMenuTimeout(t, "2\n")
	if code != 2 {
		t.Fatalf("[2] then EOF exit = %d, want 2 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Config file: ") {
		t.Fatalf("[2] output missing config prompt:\n%s", out)
	}
	if !strings.Contains(errOut, "INVALID CONFIG") {
		t.Fatalf("[2] then EOF stderr = %q, want INVALID CONFIG", errOut)
	}
}

func TestMenuAbout(t *testing.T) {
	code, out, errOut := runMenu("8\n")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "hunt the monsters, become the dragon") {
		t.Fatalf("About output missing motto:\n%s", out)
	}
}

// [3]-[7] route to "<subcommand> --help"; no subcommand implements
// --help, so each prints its usage line to stderr and exits 2.
// Pin that contract — in particular [4] must reach client-report
// (there is no bare "report" subcommand, which used to fall
// through to "unrecognised argument: --help").
func TestMenuHelpPaths(t *testing.T) {
	cases := []struct{ choice, usage string }{
		{"3", "usage: b0la-hunt3r replay "},
		{"4", "usage: b0la-hunt3r client-report "},
		{"5", "usage: b0la-hunt3r coverage "},
		{"6", "usage: b0la-hunt3r exposure "},
		{"7", "usage: b0la-hunt3r signals "},
	}
	for _, tc := range cases {
		code, _, errOut := runMenu(tc.choice + "\n")
		if code != 2 {
			t.Errorf("[%s] exit = %d, want 2 (stderr: %s)", tc.choice, code, errOut)
		}
		if !strings.Contains(errOut, tc.usage) {
			t.Errorf("[%s] stderr = %q, want it to contain %q", tc.choice, errOut, tc.usage)
		}
		if strings.Contains(errOut, "unrecognised argument") {
			t.Errorf("[%s] stderr = %q, must not be an unrecognised-argument error", tc.choice, errOut)
		}
	}
}

func TestMenuValidateConfig(t *testing.T) {
	path := writeTemp(t, goodConfig)
	code, out, errOut := runMenu("2\n" + path + "\n")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Config file: ") {
		t.Fatalf("output missing config prompt:\n%s", out)
	}
	if !strings.Contains(out, "Config OK") || !strings.Contains(out, "identities: 2") {
		t.Fatalf("output missing Config OK / identities: 2:\n%s", out)
	}
	if strings.Contains(out, "test-token-alice") || strings.Contains(out, "test-session-bob") {
		t.Fatal("auth value leaked into menu validate-config output")
	}
}

func TestMenuValidateConfigMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-identities.yaml")
	code, _, errOut := runMenu("2\n" + missing + "\n")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "INVALID CONFIG") {
		t.Fatalf("stderr = %q, want INVALID CONFIG", errOut)
	}
}

func TestMenuAnalyze(t *testing.T) {
	export := `[{"identity_label": "alice", "method": "GET", ` +
		`"url": "http://127.0.0.1:3000/api/orders/1043?order_id=1044", ` +
		`"status": 200, "request_body": "", "response_body": "{}"}]`
	path := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(path, []byte(export), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runMenu("1\n" + path + "\n")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Export file: ") {
		t.Fatalf("output missing export prompt:\n%s", out)
	}
	if !strings.Contains(out, "B0LA-HUNT3R analysis") {
		t.Fatalf("output missing analysis header:\n%s", out)
	}
}

// [9] routes to permplan (CLI 199) with a request-file prompt,
// like [1]/[2]; planning only, so the plan's own notice must
// survive the menu route.
func TestMenuPermplan(t *testing.T) {
	request := `{"identities":[{"label":"alice","role":"user"},` +
		`{"label":"bob","role":"user"}],` +
		`"operations":[{"method":"GET","operation_id":"getNote",` +
		`"path":"/api/notes/{noteId}"}]}`
	path := filepath.Join(t.TempDir(), "permplan-request.json")
	if err := os.WriteFile(path, []byte(request), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runMenu("9\n" + path + "\n")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Permplan request file: ") {
		t.Fatalf("output missing permplan prompt:\n%s", out)
	}
	if !strings.Contains(out, "B0LA-HUNT3R permutation plan") ||
		!strings.Contains(out, "planning only: no traffic sent") {
		t.Fatalf("output missing permutation plan / planning-only notice:\n%s", out)
	}
}

func TestMenuPermplanMissingFileAndEOF(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-request.json")
	code, _, errOut := runMenu("9\n" + missing + "\n")
	if code != 2 {
		t.Fatalf("missing file exit = %d, want 2 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "cannot read request") {
		t.Fatalf("missing file stderr = %q, want cannot-read-request error", errOut)
	}

	// EOF at the follow-up prompt: empty path fails cleanly.
	code, out, errOut := runMenuTimeout(t, "9\n")
	if code != 2 {
		t.Fatalf("[9] then EOF exit = %d, want 2 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "Permplan request file: ") {
		t.Fatalf("[9] output missing permplan prompt:\n%s", out)
	}
}

// Extra arguments used to be silently ignored by the dispatch;
// they are now a usage error (exit 2), like every other
// subcommand, and the menu must not start.
func TestMenuExtraArgsUsageError(t *testing.T) {
	for _, args := range [][]string{{"menu", "extra"}, {"menu", "--help"}, {"menu", "1", "2"}} {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v: exit = %d, want 2", args, code)
		}
		if !strings.Contains(errOut, "usage: b0la-hunt3r menu") {
			t.Errorf("%v: stderr = %q, want menu usage line", args, errOut)
		}
		if strings.Contains(out, "Select an option:") {
			t.Errorf("%v: menu started despite extra args:\n%s", args, out)
		}
	}
}

// [10] routes to perm-coverage (CLI 200) with plan +
// executed-record prompts; offline accounting, so the
// authenticity notice must survive the menu route.
func TestMenuPermCoverage(t *testing.T) {
	code, out, errOut := runMenu("10\n../../../examples/perm-coverage-plan.json\n../../../examples/perm-coverage-executed.json\n")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	for _, want := range []string{
		"[10] Permutation coverage (perm-coverage)",
		"Plan file (permplan --json output): ",
		"Executed record file: ",
		"B0LA-HUNT3R permutation coverage",
		"authenticity is not verified",
		"UNTESTED ROWS (32)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	// EOF at the prompts fails cleanly, never hangs.
	code, _, _ = runMenuTimeout(t, "10\n")
	if code != 2 {
		t.Fatalf("[10] then EOF exit = %d, want 2", code)
	}
}

// [11] routes to perm-diff (CLI 201) with baseline +
// current coverage report prompts.
func TestMenuPermDiff(t *testing.T) {
	code, out, errOut := runMenu("11\n../../../examples/perm-diff-baseline.json\n../../../examples/perm-diff-current.json\n")
	if code != 0 {
		t.Fatalf("[11] exit = %d, stderr: %s\n%s", code, errOut, out)
	}
	for _, want := range []string{
		"[11] Permutation diff (perm-diff)",
		"Baseline coverage report file: ",
		"Current coverage report file: ",
		"regressions: 1",
		"authenticity is not verified",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("menu [11] output missing %q:\n%s", want, out)
		}
	}
	// EOF at either prompt is an input error, not a hang.
	if code, _, _ := runMenuTimeout(t, "11\n"); code != 2 {
		t.Fatalf("[11] then EOF exit = %d, want 2", code)
	}
	if code, _, _ := runMenuTimeout(t, "11\n../../../examples/perm-diff-baseline.json\n"); code != 2 {
		t.Fatalf("[11] baseline then EOF exit = %d, want 2", code)
	}
}

// [12] routes to perm-trend (CLI 202).
func TestMenu12PermTrend(t *testing.T) {
	code, out, errOut := runMenu("12\n../../../examples/perm-trend-1.json\n../../../examples/perm-trend-2.json\n../../../examples/perm-trend-3.json\n")
	if code != 0 {
		t.Fatalf("[12] exit=%d stderr=%s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "[12] Permutation trend (perm-trend)") || !strings.Contains(out, "permutation coverage trend") {
		t.Fatalf("[12] output:\n%s", out)
	}
}

// [13] routes to telemetry-bola (CLI 203).
func TestMenu13TelemetryBola(t *testing.T) {
	code, out, errOut := runMenu("13\n../../../examples/telemetry-bola.json\n")
	if code != 0 {
		t.Fatalf("[13] exit=%d stderr=%s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "[13] Telemetry BOLA join (telemetry-bola)") || !strings.Contains(out, "passive telemetry BOLA join") {
		t.Fatalf("[13] output:\n%s", out)
	}
}

// [14] routes to fp-triage (CLI 204).
func TestMenu14FPTriage(t *testing.T) {
	code, out, errOut := runMenu("14\n../../../examples/fp-triage.json\n")
	if code != 0 {
		t.Fatalf("[14] exit=%d stderr=%s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "[14] False-positive triage (fp-triage)") || !strings.Contains(out, "false-positive triage") {
		t.Fatalf("[14] output:\n%s", out)
	}
}

// [15] routes to norm-audit (CLI 205).
func TestMenu15NormAudit(t *testing.T) {
	code, out, errOut := runMenu("15\n../../../examples/norm-audit.json\n")
	if code != 0 {
		t.Fatalf("[15] exit=%d stderr=%s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "[15] Normalisation audit (norm-audit)") || !strings.Contains(out, "normalisation audit") {
		t.Fatalf("[15] output:\n%s", out)
	}
}
