package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fptriage"
)

// cmdFPTriage is CLI 204 (2026-12-30, Week 5 day 1):
// false-positive triage of cross-identity flags using
// owner baseline/repeat, attacker, attacker-own and
// unauthenticated records. Offline, no traffic.
func cmdFPTriage(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r fp-triage [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	opts := fptriage.Options{}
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
		case arg == "--fail-on-confirmed":
			if opts.FailOnConfirmed {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnConfirmed = true
		case arg == "--fail-on-inconclusive":
			if opts.FailOnInconcl {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnInconcl = true
		case arg == "--max-confirmed" || strings.HasPrefix(arg, "--max-confirmed="):
			if opts.MaxSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v := strings.TrimPrefix(arg, "--max-confirmed=")
			if arg == "--max-confirmed" {
				if i+1 >= len(argv) {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				v = argv[i]
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MaxConfirmed, opts.MaxSet = n, true
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, usage)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	raw, err := readBounded(positional[0], 32<<20)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read cases: %s\n", errNoEcho(err, positional[0]))
		return 2
	}
	in, err := fptriage.ParseInput(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	rep, err := fptriage.Build(in, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		for _, line := range strings.SplitAfter(fptriage.RenderText(rep), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R false-positive"):
				fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "confirmed_leak "):
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "false_positive"):
				fmt.Fprintln(stdout, "\033[33m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "enforced "):
				fmt.Fprintln(stdout, "\033[32m\033[1m"+trimmed+"\033[0m")
			case trimmed == "gate: PASS":
				fmt.Fprintln(stdout, "\033[32m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "gate: TRIPPED"):
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			default:
				fmt.Fprint(stdout, line)
			}
		}
	}
	if cw.err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", cw.err)
		return 2
	}
	if rep.Gate.Tripped {
		return 1
	}
	return 0
}
