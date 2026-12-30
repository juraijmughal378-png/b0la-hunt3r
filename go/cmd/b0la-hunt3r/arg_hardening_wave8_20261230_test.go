package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wave 8 (2026-12-30) CLI arg-parsing hardening for the
// perm/telemetry/fp/report commands: duplicate flags are
// usage errors (house style: autorize-import, report-lint,
// client-report --taxonomy), value flags accept the
// --name=value form everywhere, bool flags refuse a glued
// value, negative numbers are refused in both forms,
// unknown flags are refused without echoing their value,
// and a flag-like or empty value is a missing value, not
// silently swallowed. Usage text is unchanged.
func TestArgHardeningWave8(t *testing.T) {
	dir := t.TempDir()
	spec := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(spec, []byte(`{"openapi":"3.0.0","paths":{"/api/notes/{id}":{"get":{"operationId":"getNote"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	matrix := filepath.Join(dir, "matrix.json")
	if err := os.WriteFile(matrix, []byte(
		`[{"name":"put-other","method":"PUT","verdict":"CONFIRMED","class":"object_write","reportable":true,"cleanup_verified":true,"detail":"bob modified alice object","duration_ms":12}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := "../../../examples/permplan-sample-request.json"
	covPlan := "../../../examples/perm-coverage-plan.json"
	covExec := "../../../examples/perm-coverage-executed.json"
	base := "../../../examples/perm-diff-baseline.json"
	cur := "../../../examples/perm-diff-current.json"
	t1 := "../../../examples/perm-trend-1.json"
	t2 := "../../../examples/perm-trend-2.json"
	t3 := "../../../examples/perm-trend-3.json"
	telemetry := "../../../examples/telemetry-bola.json"
	fp := "../../../examples/fp-triage.json"
	pack := "../../../examples/client-report-sample-pack.json"

	bad := [][]string{
		// permplan: duplicate bool/spec, empty = value,
		// flag-like identity value, glued bool, unknown.
		{"permplan", "--json", "--json", plan},
		{"permplan", "--spec", spec, "--spec", spec, "--identity", "alice=user"},
		{"permplan", "--spec=" + spec, "--spec", spec, "--identity", "alice=user"},
		{"permplan", "--spec=", plan},
		{"permplan", "--spec", spec, "--identity", "--json"},
		{"permplan", "--json=true", plan},
		{"permplan", "--bogus=wave8secret", plan},
		// perm-coverage: duplicate bools, glued bool, unknown.
		{"perm-coverage", "--json", "--json", covPlan, covExec},
		{"perm-coverage", "--require-complete", "--require-complete", covPlan, covExec},
		{"perm-coverage", "--emit-untested", "--emit-untested", covPlan, covExec},
		{"perm-coverage", "--json=true", covPlan, covExec},
		{"perm-coverage", "--bogus=wave8secret", covPlan, covExec},
		// perm-diff: duplicate bools, negative/empty percent
		// in both forms, glued bool, unknown.
		{"perm-diff", "--json", "--json", base, cur},
		{"perm-diff", "--fail-on-regression", "--fail-on-regression", base, cur},
		{"perm-diff", "--emit-worklist", "--emit-worklist", base, cur},
		{"perm-diff", "--min-coverage=-1", base, cur},
		{"perm-diff", "--min-coverage", "-1", base, cur},
		{"perm-diff", "--max-change-percent=-0.5", base, cur},
		{"perm-diff", "--min-coverage=", base, cur},
		{"perm-diff", "--json=true", base, cur},
		{"perm-diff", "--bogus=wave8secret", base, cur},
		// perm-trend: duplicate bools, negative percent in
		// both forms, duplicate numeric across forms.
		{"perm-trend", "--json", "--json", t1, t2, t3},
		{"perm-trend", "--fail-on-flap", "--fail-on-flap", t1, t2, t3},
		{"perm-trend", "--min-final-coverage=-1", t1, t2, t3},
		{"perm-trend", "--min-final-coverage", "-1", t1, t2, t3},
		{"perm-trend", "--min-final-coverage", "10", "--min-final-coverage=20", t1, t2, t3},
		{"perm-trend", "--bogus=wave8secret", t1, t2, t3},
		// telemetry-bola: duplicate bools, negative count
		// in = form, glued bool, unknown.
		{"telemetry-bola", "--json", "--json", telemetry},
		{"telemetry-bola", "--fail-on-violation", "--fail-on-violation", telemetry},
		{"telemetry-bola", "--max-violations=-1", telemetry},
		{"telemetry-bola", "--json=true", telemetry},
		{"telemetry-bola", "--bogus=wave8secret", telemetry},
		// fp-triage: same shapes.
		{"fp-triage", "--json", "--json", fp},
		{"fp-triage", "--fail-on-confirmed", "--fail-on-confirmed", fp},
		{"fp-triage", "--max-confirmed=-2", fp},
		{"fp-triage", "--max-confirmed", "-2", fp},
		{"fp-triage", "--json=true", fp},
		{"fp-triage", "--bogus=wave8secret", fp},
		// client-report: duplicate value flags (both forms),
		// flag-like/empty value, glued bool, unknown.
		{"client-report", "--title", "A", "--title", "B", pack},
		{"client-report", "--format", "md", "--format=html", pack},
		{"client-report", "--title", "--taxonomy", pack},
		{"client-report", "--title=--taxonomy", pack},
		{"client-report", "--title=", pack},
		{"client-report", "--taxonomy=true", pack},
		{"client-report", "--bogus=wave8secret", pack},
		// matrix-report: duplicate value flag, flag-like
		// --out value, unknown.
		{"matrix-report", "--owner", "alice", "--owner", "bob", "--as", "bob", "--in", matrix},
		{"matrix-report", "--owner", "alice", "--as", "bob", "--in", matrix, "--out", "--format"},
		{"matrix-report", "--owner", "alice", "--as", "bob", "--in", matrix, "--out=--format"},
		{"matrix-report", "--bogus=wave8secret", "--owner", "alice", "--as", "bob", "--in", matrix},
	}
	for _, args := range bad {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
		if out != "" {
			t.Errorf("%v stdout not empty on usage error: %.120s", args, out)
		}
		if !strings.Contains(errOut, "usage:") {
			t.Errorf("%v stderr missing usage: %q", args, errOut)
		}
		if strings.Contains(out+errOut, "wave8secret") {
			t.Errorf("%v echoed unknown-flag value", args)
		}
	}

	// Positive controls: single flags, = forms for value
	// flags, repeatable --identity, spaced numeric forms.
	good := [][]string{
		{"permplan", "--json", plan},
		{"permplan", "--spec=" + spec, "--identity=alice=user", "--identity", "bob=user"},
		{"perm-coverage", "--json", covPlan, covExec},
		{"perm-diff", "--min-coverage=10", base, cur},
		{"perm-diff", "--max-change-percent", "100", base, cur},
		{"perm-trend", "--min-final-coverage=0", t1, t2, t3},
		{"perm-trend", "--min-final-coverage", "0", t1, t2, t3},
		{"telemetry-bola", "--max-violations=99", telemetry},
		{"fp-triage", "--max-confirmed=99", fp},
		{"client-report", "--title=Acme", "--format=md", pack},
		{"client-report", "--title", "Acme Corp", pack},
		{"matrix-report", "--owner=alice", "--as=bob", "--in=" + matrix},
		{"matrix-report", "--owner", "alice", "--as", "bob", "--in", matrix},
	}
	for _, args := range good {
		code, out, errOut := runCLI(args...)
		if code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
		if out == "" {
			t.Errorf("%v stdout empty on success", args)
		}
	}
}
