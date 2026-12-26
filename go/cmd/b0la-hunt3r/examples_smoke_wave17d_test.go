package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Wave 17D (2026-12-22 evening) examples smoke: the
// examples/README.md claims are pinned against a fresh
// build, not just exit codes. The pre-existing
// TestExamplesParseAndDocumentedCommandsRun only parsed
// top-level examples/*.json and ran the 15 documented
// commands for exit 0; it could not see nested JSON
// (verify-pack-sample/), a fixture dropped from the
// README, a README path that no longer exists, a quoted
// verdict count drifting (collection-leak as_expected
// 4 -> 6), or a sample export whose subcommand broke.
// This file closes those gaps. Everything is offline:
// recorded fixtures and temp dirs only, no traffic.

const wave17dExamplesDir = "../../../examples"

func wave17dReadme(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(wave17dExamplesDir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func wave17dRun(t *testing.T, wantCode int, args ...string) string {
	t.Helper()
	code, stdout, stderr := runCLI(args...)
	if code != wantCode {
		t.Fatalf("b0la-hunt3r %s: exit=%d, want %d (stderr: %s)",
			strings.Join(args, " "), code, wantCode, stderr)
	}
	return stdout + stderr
}

func wave17dWant(t *testing.T, out string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(out, sub) {
			t.Errorf("output missing %q\noutput:\n%s", sub, out)
		}
	}
}

// Every examples/ file (recursively) is named in the
// README, every examples/... path named in the
// README exists, and every examples/**/*.json parses.
func TestExamplesSmokeWave17DInventory(t *testing.T) {
	readme := wave17dReadme(t)
	jsonCount := 0
	err := filepath.WalkDir(wave17dExamplesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == wave17dExamplesDir {
			return nil
		}
		if d.Name() != "README.md" && !strings.Contains(readme, d.Name()) {
			t.Errorf("%s is not named in examples/README.md", path)
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			jsonCount++
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !json.Valid(raw) {
				t.Errorf("%s does not parse as JSON", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if jsonCount == 0 {
		t.Fatal("no examples/**/*.json files found")
	}
	pathRe := regexp.MustCompile(`(examples/[A-Za-z0-9_./-]+)`)
	seen := map[string]bool{}
	for _, m := range pathRe.FindAllStringSubmatch(readme, -1) {
		p := strings.TrimRight(m[1], ".,)")
		if seen[p] {
			continue
		}
		seen[p] = true
		if _, err := os.Stat(filepath.Join("../../..", p)); err != nil {
			t.Errorf("examples/README.md names %s, which does not exist: %v", p, err)
		}
	}
	if len(seen) == 0 {
		t.Fatal("no examples/... paths found in examples/README.md")
	}
}

// Every *-sample-export.json fixture runs clean under
// the subcommand the README assigns it (explicit
// "`file` — the `cmd` subcommand" bullets), falling
// back to the hyphen-normalised usage catalogue for
// grouped bullets. bulk/shadow take their --spec twin.
func TestExamplesSmokeWave17DSampleExportsRun(t *testing.T) {
	readme := wave17dReadme(t)
	explicit := map[string]string{}
	mapRe := regexp.MustCompile("(?s)`([a-z0-9-]+-sample-export\\.json)`[^`]*?the `([a-z0-9-]+)`\\s+subcommand")
	for _, m := range mapRe.FindAllStringSubmatch(readme, -1) {
		explicit[m[1]] = m[2]
	}
	// Usage catalogue: normalised (hyphens stripped)
	// subcommand name -> canonical spelling.
	_, usage, _ := runCLI()
	byNormalised := map[string]string{}
	usageRe := regexp.MustCompile(`(?m)^\s*b0la-hunt3r ([a-z0-9-]+)\b`)
	for _, m := range usageRe.FindAllStringSubmatch(usage, -1) {
		byNormalised[strings.ReplaceAll(m[1], "-", "")] = m[1]
	}
	if len(byNormalised) == 0 {
		t.Fatal("no subcommands parsed from usage output")
	}
	// Fixtures whose README bullet names a command
	// inline instead of "the `cmd` subcommand".
	explicit["collection-leak-sample-export.json"] = "analyze"

	entries, err := os.ReadDir(wave17dExamplesDir)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, "-sample-export.json") {
			continue
		}
		stem := strings.TrimSuffix(name, "-sample-export.json")
		cmd, ok := explicit[name]
		if !ok {
			cmd, ok = byNormalised[strings.ReplaceAll(stem, "-", "")]
		}
		if !ok {
			t.Errorf("%s: no subcommand mapping (README bullet or usage catalogue)", name)
			continue
		}
		args := []string{cmd}
		if cmd == "bulk" || cmd == "shadow" {
			args = append(args, "--spec",
				filepath.Join(wave17dExamplesDir, stem+"-sample-spec.json"))
		}
		args = append(args, filepath.Join(wave17dExamplesDir, name))
		code, _, stderr := runCLI(args...)
		if code != 0 {
			t.Errorf("%s under %s: exit=%d (stderr: %s)", name, cmd, code, stderr)
		}
		ran++
	}
	if ran == 0 {
		t.Fatal("no *-sample-export.json fixtures ran")
	}
	t.Logf("sample-export fixtures run: %d", ran)
}

// The verdict/count lines examples/README.md quotes,
// pinned verbatim (bench/similarity run at 2 iterations:
// the quoted counts are iteration-independent).
func TestExamplesSmokeWave17DQuotedOutputs(t *testing.T) {
	ex := func(name string) string {
		return filepath.Join(wave17dExamplesDir, name)
	}
	cases := []struct {
		args []string
		want []string
	}{
		// as_expected 6 -> 4 on 2026-12-26: accessmatrix
		// double-count fix removed two fabricated verdicts
		// (path-ID + body-ID refs of one object split
		// across namesakes); 4 is the honest count.
		{[]string{"analyze", ex("collection-leak-sample-export.json")},
			[]string{"as_expected: 4", "inconclusive: 0", "policy_violation: 1",
				"bob -> object 42"}},
		{[]string{"analyze", ex("sample-export.json")},
			[]string{"as_expected: 7", "inconclusive: 1", "policy_violation: 1"}},
		{[]string{"coverage", "--spec", ex("sample-spec.json"), ex("sample-export.json")},
			[]string{"operations in spec: 3", "covered: 2", "uncovered: 1",
				"GET /api/admin/users"}},
		{[]string{"header-policy", ex("headerpolicy-sample-export.json")},
			[]string{"header-policy signals: 5"}},
		{[]string{"bench", "--iterations", "2", ex("sample-export.json")},
			[]string{"Signals are not findings"}},
		{[]string{"plan-lint", ex("authz-matrix-function-plan.json")},
			[]string{"plan: OK (2 checks, no problems)"}},
		{[]string{"similarity-bench", "--iterations", "2"},
			[]string{"cases: 30 (10 ground-truth vulnerable, 20 not reportable BOLA)"}},
		{[]string{"taxonomy", ex("taxonomy-findings-sample.json")},
			[]string{"total=5 classified=4 unclassified=1 shared_by_design=1"}},
		{[]string{"report-lint", ex("reportlint-sample.json")},
			[]string{"Report lint: PASS", "findings=1 errors=0 warnings=0 total=0"}},
		{[]string{"soft200-judge", ex("soft200-responses-sample.json")},
			[]string{"enforced", "rule=soft200_error_body", "soft200=true"}},
		{[]string{"verify-pack", ex("verify-pack-sample")},
			[]string{"verified: 3 file(s) match manifest.json"}},
		{[]string{"profile-diff", "--content-type", "application/json",
			ex("profile-diff-a.json"), ex("profile-diff-b.json")},
			[]string{"verdict=equal", "difference_count=0", "triage_only=true"}},
		{[]string{"round2-plan", ex("round2-plan-sample-export.json")},
			[]string{"exchanges=2 total_entries=17 safe=7 destructive=10", "planning only"}},
		{[]string{"validate-config", ex("identities.example.yaml")},
			[]string{"Config OK", "identities: 2"}},
		// Regression: the verify-action placeholders were
		// identical, so the file's own suggested
		// validate-config refused it (exit 2) once the
		// duplicate-credential guard landed.
		{[]string{"validate-config", ex("verify-action-identities.example.yaml")},
			[]string{"Config OK", "identities: 2"}},
	}
	for _, tc := range cases {
		out := wave17dRun(t, 0, tc.args...)
		wave17dWant(t, out, tc.want...)
	}

	// client-report + negtest write artefacts: temp dirs,
	// never the fixed /tmp paths the README shows.
	tmp := t.TempDir()
	out := wave17dRun(t, 0, "client-report",
		"--title", "Access-control-audit-example",
		"--client", "Example-local-lab-fixture",
		"--date", "2026-12-16", "--owner", "admin", "--as", "bob",
		"--matrix", ex("client-report-sample-matrix.json"),
		"--format", "md", "--out", filepath.Join(tmp, "report.md"),
		ex("client-report-sample-pack.json"))
	wave17dWant(t, out, "1 confirmed finding(s), 2 matrix check(s)")

	suite := filepath.Join(tmp, "negtest-suite")
	out = wave17dRun(t, 0, "negtest", "--out-dir", suite,
		ex("negtest-findings-sample.json"))
	wave17dWant(t, out, "2 case(s)", "bola_negative_test.go",
		"bola_negative.sh", "bola_negative_manifest.json")
	// Existing artefacts refuse without --force.
	wave17dRun(t, 2, "negtest", "--out-dir", suite,
		ex("negtest-findings-sample.json"))
	// --json still needs --out-dir and still writes.
	wave17dRun(t, 2, "negtest", "--json", ex("negtest-findings-sample.json"))
	out = wave17dRun(t, 0, "negtest", "--json", "--force",
		"--out-dir", suite, ex("negtest-findings-sample.json"))
	wave17dWant(t, out, `"case_count": 2`)
	if _, err := os.Stat(filepath.Join(suite, "bola_negative_test.go")); err != nil {
		t.Errorf("negtest --json did not write the suite: %v", err)
	}
	// --workflow adds the fourth artefact.
	wf := filepath.Join(tmp, "negtest-wf")
	out = wave17dRun(t, 0, "negtest", "--workflow", "--out-dir", wf,
		ex("negtest-findings-sample.json"))
	wave17dWant(t, out, "bola-negative.yml")
	if _, err := os.Stat(filepath.Join(wf, "bola-negative.yml")); err != nil {
		t.Errorf("negtest --workflow did not write bola-negative.yml: %v", err)
	}
}

// Documented claims that are not full `b0la-hunt3r ...`
// commands in the README, so the extractor in
// examples_test.go never runs them.
func TestExamplesSmokeWave17DUnextractedClaims(t *testing.T) {
	ex := func(name string) string {
		return filepath.Join(wave17dExamplesDir, name)
	}
	// plan-lint: the bundled matrix plan warns (exit 3,
	// candidate-only delete) by design; the query-action,
	// markerless and GraphQL plans lint clean.
	out := wave17dRun(t, 3, "plan-lint", ex("authz-matrix-plan.json"))
	wave17dWant(t, out, "warning", "candidate only")
	for plan, want := range map[string]string{
		"authz-matrix-query-action-plan.json": "plan: OK (5 checks, no problems)",
		"authz-matrix-markerless-plan.json":   "plan: OK (1 checks, no problems)",
		"authz-matrix-graphql-plan.json":      "plan: OK (6 checks, no problems)",
	} {
		wave17dWant(t, wave17dRun(t, 0, "plan-lint", ex(plan)), want)
	}

	// mutations-sample.json is exactly mutate-plan's
	// output on the sample export (semantic JSON equal).
	out = wave17dRun(t, 0, "mutate-plan", "--owner-id", "42",
		"--other-id", "43", ex("sample-export.json"))
	var got, want any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("mutate-plan output is not JSON: %v", err)
	}
	raw, err := os.ReadFile(ex("mutations-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mutate-plan output != examples/mutations-sample.json\ngot:  %s\nwant: %s", out, raw)
	}

	// Proof-contract fixtures meet the contract offline.
	for _, pack := range []string{
		"proof-contract-example.json", "client-report-sample-pack.json",
	} {
		wave17dWant(t, wave17dRun(t, 0, "proof-contract", ex(pack)),
			"valid: pack meets the evidence-pack contract")
	}
	// Delete/GraphQL verdict rows feed client-report as
	// coverage (6 matrix checks, confirmed count stays 1).
	tmp := t.TempDir()
	out = wave17dRun(t, 0, "client-report",
		"--matrix", ex("delete-graphql-verdicts-sample.json"),
		"--format", "md", "--out", filepath.Join(tmp, "matrix.md"),
		ex("client-report-sample-pack.json"))
	wave17dWant(t, out, "1 confirmed finding(s), 6 matrix check(s)")

	// Benchmark/Autorize/calibrate sample shapes score
	// as the README describes (labels only, nothing run).
	out = wave17dRun(t, 0, "bench-manifest", ex("bench-manifest-sample.json"),
		"arm="+ex("bench-verdicts-sample.json"))
	wave17dWant(t, out, "11 case(s), 5 vulnerable / 6 not", "manifest valid")
	out = wave17dRun(t, 0, "autorize-import", "--truth",
		ex("autorize-ground-truth-sample.json"),
		ex("autorize-verdicts-sample.csv"))
	wave17dWant(t, out, "| TP | 1 |", "| FP | 1 |")
	out = wave17dRun(t, 0, "calibrate", ex("calibrate-truth.json"),
		ex("calibrate-signals.json"))
	wave17dWant(t, out, "TP 1, FP 1, FN 1, TN 1")

	// report-lint gates: --json+--sarif is a usage
	// error; flipping canary_proof fails the gate.
	wave17dRun(t, 2, "report-lint", "--json", "--sarif",
		ex("reportlint-sample.json"))
	out = wave17dRun(t, 0, "report-lint", "--sarif",
		ex("reportlint-sample.json"))
	wave17dWant(t, out, `"version": "2.1.0"`)
	raw, err = os.ReadFile(ex("reportlint-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	findings, ok := report["findings"].([]any)
	if !ok || len(findings) != 1 {
		t.Fatalf("reportlint sample findings shape changed: %v", report["findings"])
	}
	findings[0].(map[string]any)["canary_proof"] = false
	flipped, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	flippedPath := filepath.Join(tmp, "reportlint-flipped.json")
	if err := os.WriteFile(flippedPath, flipped, 0o600); err != nil {
		t.Fatal(err)
	}
	out = wave17dRun(t, 1, "report-lint", flippedPath)
	wave17dWant(t, out, "missing_canary_proof")

	// similarity-bench sample file: corpus size in its
	// note matches the command, and each documented
	// case row matches the printed verdicts.
	raw, err = os.ReadFile(ex("similarity-bench-sample-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Note  string `json:"note"`
		Cases []struct {
			ID       string `json:"id"`
			Expected struct {
				Similarity string `json:"similarity"`
				Oracle     string `json:"oracle"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sample.Note, "30-case corpus") {
		t.Errorf("similarity sample note does not say 30-case corpus: %s", sample.Note)
	}
	bench := wave17dRun(t, 0, "similarity-bench", "--iterations", "2")
	for _, c := range sample.Cases {
		found := false
		for _, line := range strings.Split(bench, "\n") {
			if strings.Contains(line, c.ID) {
				found = true
				wave17dWant(t, line, c.Expected.Similarity, c.Expected.Oracle)
			}
		}
		if !found {
			t.Errorf("similarity-bench output has no row for sample case %s", c.ID)
		}
	}
}
