package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// cmdPermCoverage is CLI 200 (2026-12-26): execution
// coverage accounting for a permplan plan.
//
//	perm-coverage [--json] [--require-complete]
//	              <plan.json> <executed.json>
//
// Offline: no traffic is sent. The plan is permplan
// --json output; the executed record is a JSON array
// (or {"results":[...]}) of records matched to plan
// rows by row_id or by method/path/owner/accessed_as.
// Untested planned rows are stated explicitly — the
// gap replay-only tools leave invisible. Exit 0
// normally; with --require-complete, exit 1 when any
// planned row is untested, conflicting, or any
// executed record matches no planned row (CI gate).
// Input errors exit 2.
func cmdPermCoverage(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r perm-coverage [--json] [--require-complete] [--emit-untested] <plan.json> <executed.json>"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	requireComplete := false
	emitUntested := false
	var positional []string
	for _, arg := range argv {
		switch arg {
		case "--json":
			if jsonOut {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			jsonOut = true
		case "--require-complete":
			if requireComplete {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			requireComplete = true
		case "--emit-untested":
			if emitUntested {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			emitUntested = true
		default:
			if strings.HasPrefix(arg, "-") {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			positional = append(positional, arg)
		}
	}
	if len(positional) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	planRaw, err := readBounded(positional[0], 16<<20)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read plan: %s\n", errNoEcho(err, positional[0]))
		return 2
	}
	plan, err := permcoverage.ParsePlan(planRaw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	execRaw, err := readBounded(positional[1], 16<<20)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read executed record: %s\n", errNoEcho(err, positional[1]))
		return 2
	}
	executed, err := permcoverage.ParseExecuted(execRaw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	rep, err := permcoverage.Account(plan, executed)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if emitUntested {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(permcoverage.EmitUntestedPlan(rep)); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		// Colourful bold headings (operator preference);
		// the report body stays plain and diffable.
		for _, line := range strings.SplitAfter(permcoverage.RenderText(rep), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R permutation coverage"):
				fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "UNTESTED ROWS ("),
				strings.HasPrefix(trimmed, "ROW STATES ("),
				strings.HasPrefix(trimmed, "UNKNOWN EXECUTIONS ("),
				strings.HasPrefix(trimmed, "UNTESTABLE BY SWAP ("):
				fmt.Fprintln(stdout, "\033[35m\033[1m"+trimmed+"\033[0m")
			default:
				fmt.Fprint(stdout, line)
			}
		}
	}
	if cw.err != nil {
		fmt.Fprintf(stderr, "ERROR: output write failed: %v\n", cw.err)
		return 2
	}
	if requireComplete && !rep.Summary.Complete {
		return 1
	}
	return 0
}
