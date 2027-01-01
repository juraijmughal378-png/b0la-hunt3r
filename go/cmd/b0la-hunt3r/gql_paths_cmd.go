package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gqlpaths"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

// cmdGQLPaths prints the GraphQL multi-path probe plan
// (CLI 186, 2026-12-18): every recorded path to an
// object — direct field, node/nodes refetch, mutations,
// delete-like mutations — ordered by forgettability,
// each with its safety class and deterministic proof
// requirement, plus one aliased read query covering
// the read paths. Planning only: no traffic is sent,
// mutations are never rendered into the read query,
// and a served path is a signal until the oracle
// confirms it twice.
func cmdGQLPaths(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	var typeName string
	var tested map[string]bool
	var fields []string
	var files []string
	// Wave 12: --name=value is accepted, a duplicate
	// --type is a usage error (--fields/--tested stay
	// repeatable), and an empty or spaced flag-like value
	// is a missing value. Usage strings are unchanged.
	seenType := false
	usageFor := map[string]string{
		"--fields": "usage: b0la-hunt3r gql-paths [--type <Type>] [--fields <a,b>] <export.json> [...]",
		"--tested": "usage: b0la-hunt3r gql-paths [--type <Type>] [--fields <a,b>] [--tested <'query user /graphql;...'>] <export.json> [...]",
		"--type":   "usage: b0la-hunt3r gql-paths [--type <Type>] <export.json> [...]",
	}
	for i := 0; i < len(argv); i++ {
		name, value, glued := strings.Cut(argv[i], "=")
		if usage, isFlag := usageFor[name]; isFlag {
			if name == "--type" && seenType {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			if !glued {
				if i+1 >= len(argv) || argv[i+1] == "" ||
					strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				value = argv[i]
			}
			if value == "" {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			switch name {
			case "--fields":
				for _, f := range strings.Split(value, ",") {
					if f = strings.TrimSpace(f); f != "" {
						fields = append(fields, f)
					}
				}
			case "--tested":
				if tested == nil {
					tested = map[string]bool{}
				}
				for _, key := range strings.Split(value, ";") {
					if key = strings.TrimSpace(key); key != "" {
						tested[key] = true
					}
				}
			case "--type":
				seenType = true
				typeName = value
			}
			continue
		}
		if len(argv[i]) > 2 && argv[i][:2] == "--" {
			fmt.Fprintln(stderr, "ERROR: unknown flag (name withheld)")
			fmt.Fprintln(stderr, usageFor["--tested"])
			return 2
		}
		files = append(files, argv[i])
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r gql-paths [--type <Type>] <export.json> [...]")
		return 2
	}
	exchanges := loadExports(files, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	probes := gqlpaths.FilterType(gqlpaths.Plan(graphql.Analyze(exchanges)), typeName)
	fmt.Fprintln(stdout, "GraphQL multi-path probe plan (planning only, no traffic sent)")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  %s\n", gqlpaths.Summary(probes))
	for _, p := range probes {
		safety := "read-only"
		if p.StateChanging {
			safety = "STATE-CHANGING: canary object + --allow-writes only"
		}
		fmt.Fprintf(stdout, "  [%s] %s %s (%s, signal: %s, %s)\n",
			p.Kind, p.Operation, p.RootField, p.Endpoint, p.Signal, safety)
		fmt.Fprintf(stdout, "    proof required: %s\n", p.Proof)
	}
	if len(probes) == 0 {
		fmt.Fprintln(stdout, "  none: no GraphQL operations were observed in the recordings")
		return 0
	}
	if q, skipped, err := gqlpaths.AliasedReadQueryFields(probes, fields); err == nil {
		fmt.Fprintln(stdout, "  aliased read query (run as the other identity, $id = owner's canary object ID):")
		fmt.Fprintln(stdout, q)
		if len(skipped) > 0 {
			fmt.Fprintf(stdout, "  not in read query (plan separately): %v\n", skipped)
		}
	}
	if tested != nil {
		cov := gqlpaths.CoverageOf(probes, tested)
		fmt.Fprintf(stdout, "  coverage: %d/%d paths tested\n", cov.Tested, cov.Planned)
		for _, p := range cov.Untested {
			fmt.Fprintf(stdout, "    untested: %s %s %s\n", p.Operation, p.RootField, p.Endpoint)
		}
		if cov.PartialFixRisk {
			fmt.Fprintln(stdout, "  PARTIAL-FIX RISK: some paths tested, others not — a fix on the tested path does not cover the rest")
		}
	}
	fmt.Fprintln(stdout, "  note: a served path is a signal, not a finding — canary/oracle proof, reproduced twice, decides")
	return 0
}
