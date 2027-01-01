package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// Lane I (2027-01-01 wave3): a stdout write failure must
// never leave a gate/report command at exit 0/1/3 — the
// report nobody received cannot pass or trip a gate.
// failWriter is defined in writer_guard_test.go.

// shortWriter accepts all but the last byte and reports
// success: a silent truncation unless the caller checks
// the count.
type shortWriter struct{ buf bytes.Buffer }

func (s *shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.buf.Write(p[:len(p)-1])
	return len(p) - 1, nil
}

func TestLaneIPermCommandsFailingWriterExit2(t *testing.T) {
	ex := func(name string) string {
		return filepath.Join("..", "..", "..", "examples", name)
	}
	// Direct calls: menu routes to these functions, so
	// they must guard themselves, not only via run().
	direct := []struct {
		name string
		code func() int
	}{
		{"perm-coverage gate", func() int {
			var stderr bytes.Buffer
			return cmdPermCoverage(
				[]string{"--require-complete", ex("perm-coverage-plan.json"), ex("perm-coverage-executed.json")},
				&failWriter{after: 10}, &stderr)
		}},
		{"perm-coverage text", func() int {
			var stderr bytes.Buffer
			return cmdPermCoverage(
				[]string{ex("perm-coverage-plan.json"), ex("perm-coverage-executed.json")},
				&failWriter{}, &stderr)
		}},
		{"permplan text", func() int {
			var stderr bytes.Buffer
			return cmdPermplan([]string{ex("permplan-sample-request.json")},
				&failWriter{after: 10}, &stderr)
		}},
	}
	for _, c := range direct {
		if code := c.code(); code != 2 {
			t.Errorf("%s failing writer exit=%d want 2", c.name, code)
		}
	}
}

func TestLaneIDirectGateCommandsFailingWriterExit2(t *testing.T) {
	ex := func(name string) string {
		return filepath.Join("..", "..", "..", "examples", name)
	}
	cases := []struct {
		name string
		fn   func([]string, io.Writer, io.Writer) int
		args []string
	}{
		{"profile-diff", cmdProfileDiff, []string{ex("profile-diff-a.json"), ex("profile-diff-b.json")}},
		{"soft200-judge", cmdSoft200Judge, []string{ex("soft200-responses-sample.json")}},
		{"report-lint", cmdReportLint, []string{ex("reportlint-sample.json")}},
		{"taxonomy", cmdTaxonomy, []string{ex("taxonomy-findings-sample.json")}},
		{"bench-manifest", cmdBenchManifest, []string{ex("bench-manifest-sample.json")}},
		{"lab-recipes", cmdLabRecipes, nil},
		{"verify-pack", cmdVerifyPack, []string{ex("verify-pack-sample")}},
		{"autorize-import csv", cmdAutorizeImport, []string{"--csv", ex("autorize-verdicts-sample.csv")}},
		{"analyze", cmdAnalyze, []string{ex("sample-export.json")}},
		{"proof-contract", cmdProofContract, []string{ex("proof-contract-example.json")}},
		{"legacy banner", legacyMain, nil},
	}
	for _, c := range cases {
		var stderr bytes.Buffer
		if code := c.fn(c.args, &failWriter{after: 10}, &stderr); code != 2 {
			t.Errorf("%s direct failing writer exit=%d want 2 (stderr %q)",
				c.name, code, stderr.String())
		}
		var out, errBuf bytes.Buffer
		if code := c.fn(c.args, &out, &errBuf); code == 2 {
			t.Errorf("%s direct healthy writer exit=2 (stderr %q)", c.name, errBuf.String())
		}
	}
	var stderr bytes.Buffer
	if code := cmdMenuIO(strings.NewReader("0\n"), &failWriter{}, &stderr); code != 2 {
		t.Errorf("menu direct failing writer exit=%d want 2 (stderr %q)", code, stderr.String())
	}
}

func TestLaneIRunFailingWriterExit2(t *testing.T) {
	ex := func(name string) string {
		return filepath.Join("..", "..", "..", "examples", name)
	}
	cases := [][]string{
		{"perm-coverage", "--require-complete", ex("perm-coverage-plan.json"), ex("perm-coverage-executed.json")},
		{"perm-coverage", "--emit-untested", ex("perm-coverage-plan.json"), ex("perm-coverage-executed.json")},
		{"permplan", ex("permplan-sample-request.json")},
		{"permplan", "--json", ex("permplan-sample-request.json")},
		{"profile-diff", ex("profile-diff-a.json"), ex("profile-diff-b.json")},
		{"soft200-judge", ex("soft200-responses-sample.json")},
		{"report-lint", ex("reportlint-sample.json")},
		{"taxonomy", ex("taxonomy-findings-sample.json")},
		{"session-fix", ex("sessionfix-sample-export.json")},
		{"analyze", ex("sample-export.json")},
		{"proof-contract", ex("proof-contract-example.json")},
		{"verify-pack", ex("verify-pack-sample")},
		{"autorize-import", "--csv", ex("autorize-verdicts-sample.csv")},
		{"lab-recipes"},
		{"bench-manifest", ex("bench-manifest-sample.json")},
		{"client-report", ex("client-report-sample-pack.json")},
		{"round2-plan", ex("round2-plan-sample-export.json")},
		{"gql-paths", ex("sample-export.json")},
		{"similarity-bench", "--iterations", "1"},
		{"ml-export", "--rows", "5"},
		{"--version"},
		{}, // legacy banner/usage
	}
	for _, args := range cases {
		for _, after := range []int{0, 10} {
			var stderr bytes.Buffer
			if code := run(args, &failWriter{after: after}, &stderr); code != 2 {
				t.Errorf("run %v failing writer after=%d exit=%d want 2 (stderr %q)",
					args, after, code, stderr.String())
			}
		}
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code == 2 {
			t.Errorf("run %v healthy writer exit=2 (stderr %q)", args, stderr.String())
		}
		if out.Len() == 0 {
			t.Errorf("run %v healthy writer produced no stdout; case is not exercising a report", args)
		}
	}
}

func TestLaneIServeLabFailingWriterFailsFast(t *testing.T) {
	// Banner write failure must stop the lab (exit 2),
	// not leave it serving blind until Ctrl-C.
	var stderr bytes.Buffer
	if code := run([]string{"gql-live", "--serve", "--port", "0"},
		&failWriter{}, &stderr); code != 2 {
		t.Errorf("gql-live --serve failing writer exit=%d want 2 (stderr %q)",
			code, stderr.String())
	}
}

func TestLaneIShortWriteExit2(t *testing.T) {
	ex := filepath.Join("..", "..", "..", "examples", "permplan-sample-request.json")
	var stderr bytes.Buffer
	if code := run([]string{"permplan", ex}, &shortWriter{}, &stderr); code != 2 {
		t.Errorf("permplan short writer exit=%d want 2 (stderr %q)", code, stderr.String())
	}
	cw := &checkedWriter{w: &shortWriter{}}
	if _, err := cw.Write([]byte("hello")); err == nil {
		t.Error("checkedWriter short write returned nil error")
	}
	if cw.err == nil {
		t.Error("checkedWriter short write recorded no error")
	}
}

type invalidCountWriter struct{}

func (invalidCountWriter) Write(p []byte) (int, error) { return len(p) + 1, nil }

func TestLaneICheckedWriterInvalidCount(t *testing.T) {
	cw := &checkedWriter{w: invalidCountWriter{}}
	n, err := cw.Write([]byte("hello"))
	if err == nil || cw.err == nil {
		t.Errorf("invalid count: err=%v recorded=%v, want both set", err, cw.err)
	}
	if n < 0 || n > 5 {
		t.Errorf("invalid count: n=%d not clamped to [0,5]", n)
	}
	// Once failed, later writes stay failed.
	if _, err := cw.Write([]byte("again")); err == nil {
		t.Error("checkedWriter recovered after failure")
	}
}
