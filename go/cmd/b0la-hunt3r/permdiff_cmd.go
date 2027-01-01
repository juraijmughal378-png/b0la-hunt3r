package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permdiff"
)

// cmdPermDiff is CLI 201 (2026-12-27): baseline-vs-current
// diff of two perm-coverage reports.
//
//	perm-diff [--json] [--fail-on-regression]
//	          [--fail-on-new-untested]
//	          [--fail-on-new-confirmed]
//	          [--min-coverage <pct>]
//	          <baseline-coverage.json> <current-coverage.json>
//
// Offline: no traffic is sent and no finding is created.
// Both inputs are perm-coverage --json output, strictly
// parsed and arithmetic-validated before diffing, so a
// hand-edited summary cannot manufacture coverage or hide
// a confirmed row. Without a gate flag the diff is
// informational (exit 0); a tripped gate exits 1; usage
// and input errors exit 2, so CI can tell a regression
// from a broken pipeline.
func cmdPermDiff(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r perm-diff [--json] [--fail-on-regression] [--fail-on-new-untested] [--fail-on-new-confirmed] [--min-coverage <pct>] [--max-change-percent <pct>] [--emit-worklist] <baseline-coverage.json> <current-coverage.json>"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	emitWorklist := false
	opts := permdiff.Options{}
	var positional []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--json":
			if jsonOut {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			jsonOut = true
		case arg == "--emit-worklist":
			if emitWorklist {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			emitWorklist = true
		case arg == "--fail-on-regression":
			if opts.FailOnRegression {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnRegression = true
		case arg == "--fail-on-new-untested":
			if opts.FailOnNewUntested {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnNewUntested = true
		case arg == "--fail-on-new-confirmed":
			if opts.FailOnNewConfirmed {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnNewConfirmed = true
		case arg == "--max-change-percent":
			if opts.MaxChangeSet || i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			i++
			v, err := parseDecimalPercent(argv[i])
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MaxChangePercent = v
			opts.MaxChangeSet = true
		case strings.HasPrefix(arg, "--max-change-percent="):
			if opts.MaxChangeSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v, err := parseDecimalPercent(strings.TrimPrefix(arg, "--max-change-percent="))
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MaxChangePercent = v
			opts.MaxChangeSet = true
		case arg == "--min-coverage":
			if opts.MinCoverageSet || i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			i++
			v, err := parseDecimalPercent(argv[i])
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MinCoverage = v
			opts.MinCoverageSet = true
		case strings.HasPrefix(arg, "--min-coverage="):
			if opts.MinCoverageSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v, err := parseDecimalPercent(strings.TrimPrefix(arg, "--min-coverage="))
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MinCoverage = v
			opts.MinCoverageSet = true
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, usage)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	read := func(path, what string) (permcoverage.Report, bool) {
		raw, err := readBounded(path, 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read %s: %s\n", what, errNoEcho(err, path))
			return permcoverage.Report{}, false
		}
		rep, err := permcoverage.ParseReport(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %s: %v\n", what, err)
			return permcoverage.Report{}, false
		}
		return rep, true
	}
	baseline, ok := read(positional[0], "baseline coverage report")
	if !ok {
		return 2
	}
	current, ok := read(positional[1], "current coverage report")
	if !ok {
		return 2
	}
	diff, err := permdiff.Compare(baseline, current, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if emitWorklist {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(permdiff.EmitWorkList(current, diff)); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(diff); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		// Colourful bold headings (operator preference);
		// the report body stays plain and diffable.
		for _, line := range strings.SplitAfter(permdiff.RenderText(diff), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R permutation coverage diff"):
				fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "REGRESSIONS ("):
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "IMPROVEMENTS ("):
				fmt.Fprintln(stdout, "\033[32m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "PLAN DRIFT ("),
				strings.HasPrefix(trimmed, "REMOVED ROWS ("),
				strings.HasPrefix(trimmed, "ADDED ROWS ("),
				strings.HasPrefix(trimmed, "AMBIGUOUS ("),
				strings.HasPrefix(trimmed, "NEUTRAL ("):
				fmt.Fprintln(stdout, "\033[35m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "gate: TRIPPED"):
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "gate: PASS"):
				fmt.Fprintln(stdout, "\033[32m\033[1m"+trimmed+"\033[0m")
			default:
				fmt.Fprint(stdout, line)
			}
		}
	}
	if cw.err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", cw.err)
		return 2
	}
	if diff.Gate.Tripped {
		return 1
	}
	return 0
}

// parseDecimalPercent accepts plain decimal notation
// only: hex floats and exponent forms are refused so a
// CI gate threshold reads exactly as written.
func parseDecimalPercent(s string) (float64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty percent")
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r == '.') {
			return 0, fmt.Errorf("not a decimal percent")
		}
	}
	return strconv.ParseFloat(s, 64)
}

// readBounded reads at most limit+1 bytes so an
// oversized input is refused by the parser's bound
// without first loading it whole into memory.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}
