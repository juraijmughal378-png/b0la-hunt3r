package bench

// Wave 6 lane AH (2026-12-25): timing honesty second pass.
// A nonzero elapsed must not print as 0.000 ms, and a path
// alias of an export must not double-load one recording.

import (
	"strings"
	"testing"
	"time"
)

func TestLaneAHNonzeroTimingNeverPrintsZero(t *testing.T) {
	text := Result{Iterations: 10, Exchanges: 5, Signals: 1, Total: 400 * time.Nanosecond}.Text()
	for _, want := range []string{"total: <0.001 ms", "per iteration: <0.001 ms", "per exchange: <0.001 ms"} {
		if !strings.Contains(text, want) {
			t.Errorf("Text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "0.000 ms") {
		t.Errorf("nonzero timing printed as zero:\n%s", text)
	}
	// Exact zero and ordinary values keep their plain form.
	if got := formatMs(0); got != "0.000" {
		t.Errorf("formatMs(0) = %q, want 0.000", got)
	}
	if got := formatMs(1.5); got != "1.500" {
		t.Errorf("formatMs(1.5) = %q, want 1.500", got)
	}
}

func TestLaneAHParseArgsPathAliasDuplicateRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"a.json", "./a.json"},
		{"dir/../a.json", "a.json"},
		{"a.json", "a.json/"},
		{"sub/b.json", "sub/./b.json"},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want duplicate-export error", argv, args)
		}
	}
	// Genuinely different files (including case-differing
	// names on a case-sensitive filesystem) stay legal.
	args, err := ParseArgs([]string{"a.json", "sub/a.json", "A.json"})
	if err != nil || len(args.Exports) != 3 {
		t.Errorf("distinct exports = %+v, %v", args, err)
	}
}
