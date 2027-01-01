package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// cmdPermplan is CLI 199 (2026-12-25): the spec-driven
// role-pair permutation planner. Two input shapes:
//
//	permplan [--json] <request.json>
//	permplan --spec <spec.json> --identity <label>[=<role>]
//	         [--identity ...] [--json]
//
// Planning only: no traffic is sent and a plan row is not a
// finding (the plan's own notice says so on every surface).
// Identities are labels and declared roles only — credential
// material is never accepted (the request parser rejects
// unknown fields, so a pasted token fails loudly).
func cmdPermplan(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r permplan [--json] <request.json> | --spec <spec.json> --identity <label>[=<role>] [--identity ...] [--json]"
	cw := &checkedWriter{w: stdout}
	stdout = cw
	jsonOut := false
	specPath := ""
	specGiven := false
	var identities []permplan.Identity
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
		case arg == "--spec" || strings.HasPrefix(arg, "--spec="):
			// Duplicate, empty or flag-like values are
			// usage errors, never silently overwritten
			// or swallowed (wave 8).
			v := strings.TrimPrefix(arg, "--spec=")
			if arg == "--spec" {
				if i+1 >= len(argv) {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				v = argv[i]
			}
			if specGiven || v == "" || strings.HasPrefix(v, "--") {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			specPath, specGiven = v, true
		case arg == "--identity" || strings.HasPrefix(arg, "--identity="):
			v := strings.TrimPrefix(arg, "--identity=")
			if arg == "--identity" {
				if i+1 >= len(argv) {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				v = argv[i]
			}
			if strings.HasPrefix(v, "--") {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			id, ok := parsePermplanIdentity(v)
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			identities = append(identities, id)
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, usage)
			return 2
		default:
			positional = append(positional, arg)
		}
	}

	var plan permplan.Plan
	var err error
	switch {
	case specPath != "" && len(positional) == 0 && len(identities) > 0:
		spec := loadSpec(specPath, stderr)
		if spec == nil {
			return 2
		}
		plan, err = permplan.Build(coverage.SpecOperations(spec), identities, nil)
	case specPath == "" && len(positional) == 1 && len(identities) == 0:
		raw, rerr := readBounded(positional[0], 4<<20)
		if rerr != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read request: %s\n", errNoEcho(rerr, positional[0]))
			return 2
		}
		plan, err = permplan.ParseAndBuild(raw)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(plan); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	// Colourful bold headings (operator preference); the
	// plan body stays plain and diffable.
	text := permplan.RenderText(plan)
	for _, line := range strings.SplitAfter(text, "\n") {
		trimmed := strings.TrimRight(line, "\n")
		switch {
		case strings.HasPrefix(trimmed, "B0LA-HUNT3R permutation plan"):
			fmt.Fprintln(stdout, "\033[36m\033[1m"+trimmed+"\033[0m")
		case strings.HasPrefix(trimmed, "ROWS ("),
			strings.HasPrefix(trimmed, "UNTESTABLE BY SWAP ("),
			strings.HasPrefix(trimmed, "UNKNOWN PRIVILEGE ("),
			strings.HasPrefix(trimmed, "SKIPPED ("):
			fmt.Fprintln(stdout, "\033[35m\033[1m"+trimmed+"\033[0m")
		default:
			fmt.Fprint(stdout, line)
		}
	}
	if cw.err != nil {
		fmt.Fprintf(stderr, "ERROR: output write failed: %v\n", cw.err)
		return 2
	}
	return 0
}

// parsePermplanIdentity parses <label> or <label>=<role>.
// The label is a name only; anything credential-shaped is
// the planner's validation to refuse, not silently accept.
func parsePermplanIdentity(s string) (permplan.Identity, bool) {
	label, role, hasRole := strings.Cut(s, "=")
	label = strings.TrimSpace(label)
	if label == "" {
		return permplan.Identity{}, false
	}
	id := permplan.Identity{Label: label}
	if hasRole {
		role = strings.TrimSpace(role)
		if role == "" {
			return permplan.Identity{}, false
		}
		id.Role = role
	}
	return id, true
}
