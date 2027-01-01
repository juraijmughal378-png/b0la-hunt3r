package main

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/normaudit"
)

// cmdNormAudit is CLI 205 (2026-12-31, Week 5 day 2):
// audit the normalisation itself so private paths are
// never stripped before diffing. Offline, no traffic.
func cmdNormAudit(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r norm-audit [--json] [--fail-on-dangerous] [--fail-on-risky] [--fail-on-unexplained] [--max-dangerous <n>] <cases.json>"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	opts := normaudit.Options{}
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
		case arg == "--fail-on-dangerous":
			if opts.FailOnDangerous {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnDangerous = true
		case arg == "--fail-on-risky":
			if opts.FailOnRisky {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnRisky = true
		case arg == "--fail-on-unexplained":
			if opts.FailOnUnexplained {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnUnexplained = true
		case arg == "--max-dangerous" || strings.HasPrefix(arg, "--max-dangerous="):
			if opts.MaxSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v := strings.TrimPrefix(arg, "--max-dangerous=")
			if arg == "--max-dangerous" {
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
			opts.MaxDangerous, opts.MaxSet = n, true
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
	in, err := normaudit.ParseInput(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	rep, err := normaudit.Build(in, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	redactNormAuditMarkers(&rep, in)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		for _, line := range strings.SplitAfter(normaudit.RenderText(rep), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R normalisation"):
				fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "dangerous_normalisation "):
				fmt.Fprintln(stdout, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "risky_normalisation "),
				strings.HasPrefix(trimmed, "unexplained_difference "),
				strings.HasPrefix(trimmed, "inconclusive "):
				fmt.Fprintln(stdout, "\033[33m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "safe_normalisation "):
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

// redactNormAuditMarkers strips every declared private
// marker from the report before it is printed, in text
// or JSON (lane B 2026-12-31). Declared labels/paths
// already refuse the marker, but a recorded body can
// carry it as a JSON key name, and the dangerous/risky
// path built from that key ($.<marker>) then printed the
// marker verbatim — and flowed into the client report.
// Redaction is case-insensitive (marker matching is),
// longest marker first so overlapping markers redact
// whole, and counts/verdicts/gate are untouched.
func redactNormAuditMarkers(rep *normaudit.Report, in normaudit.Input) {
	seen := map[string]bool{}
	var markers []string
	for _, c := range in.Cases {
		for _, m := range c.PrivateMarkers {
			if m != "" && !seen[m] {
				seen[m] = true
				markers = append(markers, m)
			}
		}
	}
	if len(markers) == 0 {
		return
	}
	sort.Slice(markers, func(i, j int) bool { return len(markers[i]) > len(markers[j]) })
	patterns := make([]*regexp.Regexp, 0, len(markers))
	for _, m := range markers {
		patterns = append(patterns, regexp.MustCompile("(?i)"+regexp.QuoteMeta(m)))
	}
	redact := func(s string) string {
		// Iterate: the placeholder itself can contain the
		// marker (marker "redacted" or "[redacted]"), and
		// removing a marker can join its neighbours into
		// the marker again. Later passes remove outright,
		// which strictly shrinks the string, so this
		// terminates with no marker left.
		for pass := 0; pass < 64; pass++ {
			present := false
			for _, p := range patterns {
				if p.MatchString(s) {
					present = true
					break
				}
			}
			if !present {
				return s
			}
			replacement := "[redacted]"
			if pass > 0 {
				replacement = ""
			}
			for _, p := range patterns {
				s = p.ReplaceAllString(s, replacement)
			}
		}
		return s
	}
	redactAll := func(in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = redact(s)
		}
		return out
	}
	// Only the body-derived path lists can carry a body
	// key name; labels/ignore rules already refuse the
	// marker, and Notice/Reason/Gate are fixed producer
	// text a marker could merely be a substring of —
	// redacting those would break the report schema the
	// client-report conversion recounts.
	for i := range rep.Rows {
		r := &rep.Rows[i]
		r.DangerousPaths = redactAll(r.DangerousPaths)
		r.RiskyPaths = redactAll(r.RiskyPaths)
	}
}
