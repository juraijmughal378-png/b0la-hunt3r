package main

import (
	"strings"
	"testing"
)

func TestSimilarityBenchCommand(t *testing.T) {
	code, out, _ := runCLI("similarity-bench", "--iterations", "2")
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"Autorize-equivalent similarity baseline (reimplementation — not Autorize, not Burp)",
		"live-lab Autorize itself was NOT run (no Burp)",
		"similarity baseline: TP 6, FP 11, FN 4, TN 9",
		"deterministic oracle: TP 8, FP 0, FN 2, TN 10",
		"public-identical-post",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"b0la-canary-", "alice.private@example.test"} {
		if strings.Contains(out, leak) {
			t.Errorf("output leaks %q", leak)
		}
	}
	// Deterministic apart from the timing line: two runs
	// agree on every other line.
	_, out2, _ := runCLI("similarity-bench", "--iterations=2")
	stripTiming := func(s string) string {
		var kept []string
		for _, line := range strings.Split(s, "\n") {
			if !strings.Contains(line, "timing (judging only") {
				kept = append(kept, line)
			}
		}
		return strings.Join(kept, "\n")
	}
	if stripTiming(out) != stripTiming(out2) {
		t.Fatal("similarity-bench output not deterministic apart from timing")
	}
}

func TestSimilarityBenchUsageErrors(t *testing.T) {
	for _, argv := range [][]string{
		{"similarity-bench", "--iterations"},
		{"similarity-bench", "--iterations", "0"},
		{"similarity-bench", "--iterations", "abc"},
		{"similarity-bench", "--iterations=10001"},
		{"similarity-bench", "--bogus"},
		{"similarity-bench", "extra.json"},
	} {
		if code, _, _ := runCLI(argv...); code != 2 {
			t.Errorf("%v: exit=%d, want 2", argv, code)
		}
	}
}
