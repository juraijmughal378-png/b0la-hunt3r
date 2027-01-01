package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permtrend"
)

// cmdPermTrend is CLI 202 (2026-12-28): coverage trend
// across 3+ perm-coverage snapshots in chronological
// order — flapping rows and coverage sawtooth that a
// two-snapshot diff nets away. Offline, no traffic.
func cmdPermTrend(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r perm-trend [--json] [--fail-on-flap] [--fail-on-any-regression] [--fail-on-coverage-drop] [--fail-on-final-confirmed] [--min-final-coverage <pct>] <coverage1.json> <coverage2.json> <coverage3.json> [...]"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	opts := permtrend.Options{}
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
		case arg == "--fail-on-flap":
			if opts.FailOnFlap {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnFlap = true
		case arg == "--fail-on-any-regression":
			if opts.FailOnAnyRegression {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnAnyRegression = true
		case arg == "--fail-on-coverage-drop":
			if opts.FailOnCoverageDrop {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnCoverageDrop = true
		case arg == "--fail-on-final-confirmed":
			if opts.FailOnFinalConfirmed {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnFinalConfirmed = true
		case arg == "--min-final-coverage" || strings.HasPrefix(arg, "--min-final-coverage="):
			if opts.MinFinalSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v := strings.TrimPrefix(arg, "--min-final-coverage=")
			if arg == "--min-final-coverage" {
				if i+1 >= len(argv) {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				v = argv[i]
			}
			f, err := parseDecimalPercent(v)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 100 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MinFinalCoverage = f
			opts.MinFinalSet = true
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, usage)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) < 3 || len(positional) > permtrend.MaxSnapshots {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var reports []permcoverage.Report
	for idx, path := range positional {
		raw, err := readBounded(path, 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read snapshot %d: %s\n", idx, errNoEcho(err, path))
			return 2
		}
		rep, err := permcoverage.ParseReport(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: snapshot %d: %v\n", idx, err)
			return 2
		}
		reports = append(reports, rep)
	}
	trend, err := permtrend.Build(reports, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(trend); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		for _, line := range strings.SplitAfter(permtrend.RenderText(trend), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R permutation coverage trend"):
				fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "FLAPPING ROWS ("):
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "SNAPSHOTS"), strings.HasPrefix(trimmed, "STEPS"):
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
	if trend.Gate.Tripped {
		return 1
	}
	return 0
}
