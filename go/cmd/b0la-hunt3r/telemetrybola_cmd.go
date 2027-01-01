package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/telemetrybola"
)

// cmdTelemetryBola is CLI 203 (2026-12-29): passive join
// of access + authentication + ownership telemetry into
// cross-principal violation labels, shared/public/admin
// guards, state-changing split and enumeration
// sequentiality. Offline, no traffic.
func cmdTelemetryBola(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r telemetry-bola [--json] [--fail-on-violation] [--fail-on-state-changing] [--fail-on-enumeration] [--max-violations <n>] <telemetry.json>"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	opts := telemetrybola.Options{}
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
		case arg == "--fail-on-violation":
			if opts.FailOnViolation {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnViolation = true
		case arg == "--fail-on-state-changing":
			if opts.FailOnStateChanging {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnStateChanging = true
		case arg == "--fail-on-enumeration":
			if opts.FailOnEnumeration {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnEnumeration = true
		case arg == "--max-violations" || strings.HasPrefix(arg, "--max-violations="):
			if opts.MaxSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v := strings.TrimPrefix(arg, "--max-violations=")
			if arg == "--max-violations" {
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
			opts.MaxViolations, opts.MaxSet = n, true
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
		fmt.Fprintf(stderr, "ERROR: cannot read telemetry: %s\n", errNoEcho(err, positional[0]))
		return 2
	}
	in, err := telemetrybola.ParseInput(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	rep, err := telemetrybola.Build(in, opts)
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
		for _, line := range strings.SplitAfter(telemetrybola.RenderText(rep), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R passive telemetry"):
				fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
			case trimmed == "VIOLATION ROWS":
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "ENUMERATION"):
				fmt.Fprintln(stdout, "\033[35m\033[1m"+trimmed+"\033[0m")
			case trimmed == "gate: TRIPPED":
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case trimmed == "gate: PASS":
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
	if rep.Gate.Tripped {
		return 1
	}
	return 0
}
