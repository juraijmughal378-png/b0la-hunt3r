// Command b0la-hunt3r is the B0LA-HUNT3R command-line entry point
// (Go port; mirrors b0la_hunt3r/cli.py).
//
// The Week 1 behaviour is preserved: with no arguments the banner and
// a status summary print; a bare target argument is scope-checked
// and refused with exit 2 when it is out of scope. Subcommands wire
// the library modules into one-command flows:
//
//	validate-config <file>     check an identities YAML file
//	analyze <export.json> [...]  ownership map + access matrix +
//	                           verdicts over recorded traffic
//	coverage --spec <spec.json> <export.json> [...]
//	                           spec coverage of the recordings
//	exposure --spec <spec.json> <export.json> [...]
//	                           excessive data exposure in responses
//	jwt-claims <identities.yaml>
//	                           passive JWT claim inventory per identity
//	depgraph --spec <spec.json>
//	                           producer -> consumer edges from the spec
//	import-har <file.har> --as <label> --out <export.json>
//	                           convert a HAR capture into a Recorder export
//	ids <export.json> [...]    identifier-format profile per endpoint family
//	spec-security --spec <spec.json>
//	                           declared-authentication inventory
//
// The mass-assignment prober deliberately has no subcommand: it
// consumes a *recorded* update Exchange — method, URL and the
// original JSON body of an identity's own update — and no set of CLI
// flags can supply that body honestly (see DESIGN.md, "CLI").
package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/accessmatrix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/depgraph"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/exposure"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/idanalysis"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jwtclaims"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/specsecurity"
)

// version mirrors b0la_hunt3r/__init__.py __version__.
const version = "0.1.0"

// banner is the Kali-style banner, preserved from the Python CLI.
const banner = `
 ____   ___  _        _       _   _ _   _ _   _ _____ _____ ____
| __ ) / _ \| |      / \     | | | | | | | \ | |_   _|___ /|  _ \
|  _ \| | | | |     / _ \    | |_| | | | |  \| | | |   |_ \| |_) |
| |_) | |_| | |___ / ___ \   |  _  | |_| | |\  | | |  ___) |  _ <
|____/ \___/|_____/_/   \_\  |_| |_|\___/|_| \_| |_| |____/|_| \_\
        verification-first BOLA hunter — no finding without proof
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(argv []string, stdout, stderr io.Writer) int {
	if len(argv) > 0 {
		switch argv[0] {
		case "validate-config":
			return cmdValidateConfig(argv[1:], stdout, stderr)
		case "analyze":
			return cmdAnalyze(argv[1:], stdout, stderr)
		case "coverage":
			return cmdCoverage(argv[1:], stdout, stderr)
		case "exposure":
			return cmdExposure(argv[1:], stdout, stderr)
		case "jwt-claims":
			return cmdJwtClaims(argv[1:], stdout, stderr)
		case "depgraph":
			return cmdDepgraph(argv[1:], stdout, stderr)
		case "import-har":
			return cmdImportHar(argv[1:], stdout, stderr)
		case "ids":
			return cmdIds(argv[1:], stdout, stderr)
		case "spec-security":
			return cmdSpecSecurity(argv[1:], stdout, stderr)
		case "--version", "-version":
			fmt.Fprintf(stdout, "B0LA-HUNT3R %s\n", version)
			return 0
		}
	}
	return legacyMain(argv, stdout, stderr)
}

// legacyMain preserves the Python CLI's original front end: banner,
// status with no target, scope check with a bare target.
func legacyMain(argv []string, stdout, stderr io.Writer) int {
	var target string
	for _, a := range argv {
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(stderr, "unrecognised argument: %s\n", a)
			return 2
		}
		target = a
	}

	fmt.Fprint(stdout, banner)
	if target == "" {
		fmt.Fprintln(stdout, "Status: recorder, ownership map, session values, mass-assignment")
		fmt.Fprintln(stdout, "prober, spec coverage, the access matrix, the exposure")
		fmt.Fprintln(stdout, "detector, the JWT claim inventory and the spec dependency")
		fmt.Fprintln(stdout, "graph are built and wired into the subcommands below. The")
		fmt.Fprintln(stdout, "cross-identity replay engine lands in Week 3; the Oracle in")
		fmt.Fprintln(stdout, "Week 4 (see DESIGN.md).")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Usage:")
		fmt.Fprintln(stdout, "  b0la-hunt3r <target-url>                  scope-check a target")
		fmt.Fprintln(stdout, "  b0la-hunt3r validate-config <file>        check an identities file")
		fmt.Fprintln(stdout, "  b0la-hunt3r analyze <export.json> [...]   map + matrix + verdicts")
		fmt.Fprintln(stdout, "  b0la-hunt3r coverage --spec <spec.json> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r exposure --spec <spec.json> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r jwt-claims <identities.yaml>")
		fmt.Fprintln(stdout, "  b0la-hunt3r depgraph --spec <spec.json>")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Try the bundled sample:  b0la-hunt3r analyze examples/sample-export.json")
		return 0
	}

	if _, err := scope.DefaultScope().Check(target); err != nil {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Target in scope: %s\n", target)
	fmt.Fprintln(stdout, "Scope check only — record traffic with the Recorder (see labs/),")
	fmt.Fprintln(stdout, "then run `b0la-hunt3r analyze <export.json>` over the export.")
	return 0
}

// loadExports loads every export file; it prints the error and
// returns nil on the first file that cannot be read as a Recorder
// export (mirrors the Python CLI's _load_exports).
func loadExports(paths []string, stderr io.Writer) []models.Exchange {
	exchanges := []models.Exchange{}
	for _, path := range paths {
		loaded, err := recorder.LoadExchanges(path)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read export %s: %v\n", path, err)
			return nil
		}
		exchanges = append(exchanges, loaded...)
	}
	return exchanges
}

// parseSpecFlag extracts a required --spec <path> flag and the
// remaining positional arguments; it prints a usage line and
// returns false when the flag is missing or a positional looks
// like a flag.
func parseSpecFlag(argv []string, usage string, stderr io.Writer) (string, []string, bool) {
	var spec string
	var positional []string
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--spec" {
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return "", nil, false
			}
			i++
			spec = argv[i]
			continue
		}
		if strings.HasPrefix(argv[i], "-") {
			fmt.Fprintln(stderr, usage)
			return "", nil, false
		}
		positional = append(positional, argv[i])
	}
	if spec == "" {
		fmt.Fprintln(stderr, usage)
		return "", nil, false
	}
	return spec, positional, true
}

// loadSpec reads an OpenAPI spec (JSON or YAML) for the --spec
// commands; it prints the error and returns nil on failure.
func loadSpec(path string, stderr io.Writer) map[string]any {
	spec, err := coverage.LoadSpec(path)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read spec %s: %v\n", path, err)
		return nil
	}
	return spec
}

// cmdAnalyze builds the ownership map and access matrix from
// recorded exports and classifies every exchange (mirrors the
// Python `analyze` subcommand).
func cmdAnalyze(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r analyze <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}

	own := ownership.NewOwnershipMap()
	for _, exchange := range exchanges {
		own.Observe(exchange)
	}
	matrix, err := accessmatrix.BuildAccessMatrix(own, nil, nil)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot build access matrix: %v\n", err)
		return 2
	}
	type flaggedVerdict struct {
		exchange models.Exchange
		verdict  models.AccessVerdict
	}
	counts := map[string]int{}
	var flagged []flaggedVerdict
	for _, exchange := range exchanges {
		for _, verdict := range accessmatrix.VerdictsForExchange(matrix, own, exchange) {
			counts[verdict.Verdict]++
			if verdict.Verdict != "as_expected" {
				flagged = append(flagged, flaggedVerdict{exchange, verdict})
			}
		}
	}

	var labels []string
	for _, exchange := range exchanges {
		found := false
		for _, label := range labels {
			if label == exchange.IdentityLabel {
				found = true
				break
			}
		}
		if !found {
			labels = append(labels, exchange.IdentityLabel)
		}
	}

	fmt.Fprintln(stdout, "B0LA-HUNT3R analysis")
	fmt.Fprintf(stdout, "  exports: %d file(s), %d exchanges\n", len(argv), len(exchanges))
	fmt.Fprintf(stdout, "  identities seen: %s\n", strings.Join(labels, ", "))
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Ownership map")
	objects := own.AllObjects()
	fmt.Fprintf(stdout, "  objects: %d\n", len(objects))
	for _, label := range labels {
		owned := own.ObjectsOwnedBy(label)
		if len(owned) > 0 {
			fmt.Fprintf(stdout, "    %s: %d objects\n", label, len(owned))
		}
	}
	conflicts := own.Conflicts()
	fmt.Fprintf(stdout, "  true conflicts: %d\n", len(conflicts))
	for _, conflict := range conflicts {
		fmt.Fprintf(stdout, "    object %s: owner %s kept, also claimed by %s\n", conflict[0], conflict[1], conflict[2])
	}
	fmt.Fprintf(stdout, "  shared objects: %d\n", len(own.SharedObjects()))
	fmt.Fprintf(stdout, "  ambiguous bare IDs: %d\n", len(own.AmbiguousIDs()))
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Access matrix")
	expectations := matrix.Expectations()
	allowed := 0
	for _, exp := range expectations {
		if exp.Expected == "allowed" {
			allowed++
		}
	}
	fmt.Fprintf(stdout, "  expectations: %d (allowed %d, denied %d)\n", len(expectations), allowed, len(expectations)-allowed)
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Verdicts")
	for _, name := range []string{"as_expected", "inconclusive", "policy_violation"} {
		fmt.Fprintf(stdout, "  %s: %d\n", name, counts[name])
	}
	if len(flagged) > 0 {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Flagged verdicts (policy_violation and inconclusive, in full)")
		for _, item := range flagged {
			verdict := item.verdict
			fmt.Fprintf(stdout, "  [%s] %s -> object %s (expected %s)\n", verdict.Verdict, verdict.IdentityLabel, verdict.ObjectID, verdict.Expected)
			fmt.Fprintf(stdout, "      %s %s -> HTTP %d\n", item.exchange.Method, item.exchange.URL, item.exchange.Status)
			fmt.Fprintf(stdout, "      %s\n", verdict.Detail)
		}
	}
	return 0
}

// cmdCoverage diffs an OpenAPI spec's operations against recorded
// exports (mirrors the Python `coverage` subcommand).
func cmdCoverage(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r coverage --spec <spec.json> <export.json> [...]"
	specPath, exports, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}

	operations := coverage.SpecOperations(spec)
	report := coverage.CoverageReport(operations, exchanges)
	covered := 0
	for _, entry := range report {
		if entry.Hits > 0 {
			covered++
		}
	}
	labelSet := map[string]bool{}
	for _, exchange := range exchanges {
		labelSet[exchange.IdentityLabel] = true
	}
	labels := make([]string, 0, len(labelSet))
	for label := range labelSet {
		labels = append(labels, label)
	}
	sort.Strings(labels)

	fmt.Fprintf(stdout, "Coverage against %s\n", specPath)
	fmt.Fprintf(stdout, "  operations in spec: %d\n", len(operations))
	fmt.Fprintf(stdout, "  covered: %d   uncovered: %d\n", covered, len(report)-covered)
	fmt.Fprintln(stdout, "  by identity:")
	for _, label := range labels {
		hits := 0
		for _, entry := range report {
			for _, coveredBy := range entry.CoveredBy {
				if coveredBy == label {
					hits++
					break
				}
			}
		}
		fmt.Fprintf(stdout, "    %s: %d operations\n", label, hits)
	}
	if len(report)-covered > 0 {
		fmt.Fprintln(stdout, "  uncovered operations:")
		for _, entry := range report {
			if entry.Hits != 0 {
				continue
			}
			suffix := ""
			if entry.Operation.OperationID != "" {
				suffix = " (" + entry.Operation.OperationID + ")"
			}
			fmt.Fprintf(stdout, "    %s %s%s\n", entry.Operation.Method, entry.Operation.Path, suffix)
		}
	}
	return 0
}

// cmdExposure scans recorded exports for excessive data exposure
// (mirrors the Python `exposure` subcommand). Field paths only —
// values are never printed.
func cmdExposure(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r exposure --spec <spec.json> <export.json> [...]"
	specPath, exports, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}

	report := exposure.ScanExchanges(exchanges, spec)
	counts := map[string]int{}
	for _, finding := range report.Findings {
		counts[finding.Kind]++
	}
	fmt.Fprintf(stdout, "Exposure scan against %s\n", specPath)
	fmt.Fprintf(stdout, "  exchanges: %d (scanned %d, skipped non-2xx %d, skipped non-JSON %d)\n",
		len(exchanges), report.Scanned, report.SkippedNon2xx, report.SkippedNonJSON)
	fmt.Fprintf(stdout, "  operations without a declared response schema: %d\n", len(report.OperationsWithoutSchema))
	for _, operation := range report.OperationsWithoutSchema {
		fmt.Fprintf(stdout, "    %s\n", operation)
	}
	fmt.Fprintf(stdout, "  findings: %d (undeclared_field %d, sensitive_field %d)\n",
		len(report.Findings), counts["undeclared_field"], counts["sensitive_field"])
	for _, finding := range report.Findings {
		declared := "unknown"
		if finding.Declared != nil {
			if *finding.Declared {
				declared = "declared"
			} else {
				declared = "UNDECLARED"
			}
		}
		fmt.Fprintf(stdout, "  [%s] %s %s (%s; seen by %s, x%d)\n",
			finding.Kind, finding.Operation, finding.FieldPath, declared,
			strings.Join(finding.Identities, ", "), finding.Occurrences)
	}
	return 0
}

// cmdJwtClaims builds the passive JWT claim inventory per identity
// from an identities file (mirrors the Python `jwt-claims`
// subcommand). Claim names and types only — token values are never
// printed.
func cmdJwtClaims(argv []string, stdout, stderr io.Writer) int {
	if len(argv) != 1 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r jwt-claims <identities.yaml>")
		return 2
	}
	ids, err := identities.LoadIdentities(argv[0])
	if err != nil {
		fmt.Fprintf(stderr, "INVALID CONFIG: %v\n", err)
		return 2
	}
	var inventories []models.JwtClaimInventory
	for _, identity := range ids {
		inventory := jwtclaims.InventoryForIdentity(identity)
		if inventory == nil {
			fmt.Fprintf(stdout, "  - %s: no parseable JWT carried\n", identity.Label)
			continue
		}
		inventories = append(inventories, *inventory)
		names := []string{}
		for _, claim := range inventory.Claims {
			names = append(names, claim.Path)
		}
		algorithm := inventory.Algorithm
		if algorithm == "" {
			algorithm = "(none)"
		}
		expiry := "NO"
		if inventory.HasExpiry {
			expiry = "yes"
		}
		fmt.Fprintf(stdout, "  - %s: alg %s, expiry %s\n", identity.Label, algorithm, expiry)
		fmt.Fprintf(stdout, "      claims: %s\n", strings.Join(names, ", "))
		if len(inventory.AuthzClaims) > 0 {
			fmt.Fprintf(stdout, "      authorisation-weight claims: %s\n", strings.Join(inventory.AuthzClaims, ", "))
		}
		if len(inventory.IDClaims) > 0 {
			fmt.Fprintf(stdout, "      identifying claims: %s\n", strings.Join(inventory.IDClaims, ", "))
		}
	}
	if len(inventories) >= 2 {
		compared := jwtclaims.CompareInventories(inventories)
		fmt.Fprintln(stdout, "  cross-identity comparison:")
		fmt.Fprintf(stdout, "    differing claims: %s\n", joinOrNone(compared.DifferingClaims))
		fmt.Fprintf(stdout, "    shared authorisation-weight claims: %s\n", joinOrNone(compared.SharedAuthzClaims))
		fmt.Fprintf(stdout, "    tokens without expiry: %s\n", joinOrNone(compared.NoExpiry))
	}
	fmt.Fprintln(stdout, "  (claim names and types only — token values are never printed)")
	return 0
}

// cmdDepgraph infers the producer -> consumer dependency graph
// from an OpenAPI spec (mirrors the Python `depgraph` subcommand).
func cmdDepgraph(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r depgraph --spec <spec.json>"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	graph := depgraph.BuildDependencyGraph(spec)
	fmt.Fprintf(stdout, "Dependency graph for %s\n", specPath)
	fmt.Fprintf(stdout, "  edges: %d\n", len(graph.Edges))
	for _, edge := range graph.Edges {
		fmt.Fprintf(stdout, "  %s %s --(%s)--> %s %s\n",
			edge.Producer.Method, edge.Producer.Path, edge.IDField,
			edge.Consumer.Method, edge.Consumer.Path)
	}
	fmt.Fprintf(stdout, "  unresolved consumers: %d\n", len(graph.Unresolved))
	for _, operation := range graph.Unresolved {
		fmt.Fprintf(stdout, "    %s %s\n", operation.Method, operation.Path)
	}
	return 0
}

// cmdIds profiles identifier formats per endpoint family from
// recorded exports (mirrors the Python `ids` subcommand).
// Descriptive statistics only — a profile is context, never a
// finding.
func cmdIds(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r ids <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	own := ownership.NewOwnershipMap()
	for _, exchange := range exchanges {
		own.Observe(exchange)
	}
	profiles := idanalysis.ProfileFamilies(own)
	fmt.Fprintln(stdout, "Identifier-format profiles")
	if len(profiles) == 0 {
		fmt.Fprintln(stdout, "  no family-scoped objects in the exports")
		return 0
	}
	for _, profile := range profiles {
		fmt.Fprintf(stdout, "  %s\n", profile.Family)
		predictable := "no"
		if profile.Predictable {
			predictable = "yes"
		}
		fmt.Fprintf(stdout, "    ids: %d, kind: %s, predictable: %s\n", profile.Count, profile.Kind, predictable)
		if profile.MinID != "" {
			fmt.Fprintf(stdout, "    range: %s .. %s\n", profile.MinID, profile.MaxID)
		}
		if profile.EntropyBits != 0 {
			fmt.Fprintf(stdout, "    entropy (rough): ~%s bits\n", pythonFloat(profile.EntropyBits))
		}
		fmt.Fprintf(stdout, "    samples: %s\n", strings.Join(profile.Sample, ", "))
		fmt.Fprintf(stdout, "    %s\n", profile.Note)
	}
	return 0
}

// cmdSpecSecurity inventories the declared authentication of an
// OpenAPI spec (mirrors the Python `spec-security` subcommand).
func cmdSpecSecurity(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r spec-security --spec <spec.json>"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	schemes := specsecurity.SecuritySchemes(spec)
	inventory := specsecurity.SpecSecurityInventory(spec)
	counts := map[string]int{}
	for _, item := range inventory {
		counts[item.State]++
	}
	fmt.Fprintf(stdout, "Spec security inventory for %s\n", specPath)
	fmt.Fprintf(stdout, "  schemes defined: %d\n", len(schemes))
	names := make([]string, 0, len(schemes))
	for name := range schemes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(stdout, "    %s: %s\n", name, schemes[name])
	}
	fmt.Fprintf(stdout, "  operations: %d\n", len(inventory))
	for _, state := range []string{"secured", "global", "public", "undeclared"} {
		fmt.Fprintf(stdout, "    %s: %d\n", state, counts[state])
	}
	for _, state := range []string{"public", "undeclared"} {
		for _, item := range inventory {
			if item.State == state {
				fmt.Fprintf(stdout, "  %s: %s %s\n", state, item.Method, item.Path)
			}
		}
	}
	if dangling := specsecurity.DanglingSchemeReferences(spec); len(dangling) > 0 {
		fmt.Fprintf(stdout, "  dangling scheme references: %s\n", strings.Join(dangling, ", "))
	}
	return 0
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "(none)"
	}
	return strings.Join(values, ", ")
}

// pythonFloat formats a float the way Python's repr does for the
// values this CLI prints: shortest round-trip digits, with ".0"
// kept for integral values (Python prints 122.0, Go's %v prints
// 122). This keeps `ids` output byte-identical to the Python CLI.
func pythonFloat(value float64) string {
	text := strconv.FormatFloat(value, 'g', -1, 64)
	if !strings.ContainsAny(text, ".e") {
		text += ".0"
	}
	return text
}

func cmdValidateConfig(argv []string, stdout, stderr io.Writer) int {
	if len(argv) != 1 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r validate-config <file>")
		return 2
	}
	path := argv[0]
	ids, err := identities.LoadIdentities(path)
	if err != nil {
		fmt.Fprintf(stderr, "INVALID CONFIG: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Config OK: %s\n", path)
	fmt.Fprintf(stdout, "  identities: %d\n", len(ids))
	for _, id := range ids {
		fmt.Fprintf(
			stdout, "  - %s: auth header names [%s], cookie names [%s]\n",
			id.Label, strings.Join(sortedKeys(id.AuthHeaders), ", "), strings.Join(sortedKeys(id.Cookies), ", "),
		)
	}
	fmt.Fprintln(stdout, "  (names only — auth values are never printed)")
	return 0
}

// cmdImportHar converts a HAR capture into a Recorder export for one
// identity (mirrors the Python `import-har` subcommand): the
// capture's headers and cookies are dropped, never stored.
func cmdImportHar(argv []string, stdout, stderr io.Writer) int {
	var file, label, out string
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--as":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json>")
				return 2
			}
			i++
			label = argv[i]
		case "--out":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json>")
				return 2
			}
			i++
			out = argv[i]
		default:
			if strings.HasPrefix(argv[i], "-") || file != "" {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json>")
				return 2
			}
			file = argv[i]
		}
	}
	if file == "" || label == "" || out == "" {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json>")
		return 2
	}
	exchanges, err := recorder.LoadHar(file, label)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot import HAR %s: %v\n", file, err)
		return 2
	}
	if err := recorder.DumpExchanges(exchanges, out); err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot write export %s: %v\n", out, err)
		return 2
	}
	fmt.Fprintf(stdout, "Imported %d exchanges from %s as '%s' -> %s\n", len(exchanges), file, label, out)
	fmt.Fprintln(stdout, "  (headers and cookies from the capture were dropped, not stored)")
	return 0
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return []string{"(none)"}
	}
	return keys
}
