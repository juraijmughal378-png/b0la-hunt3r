package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/clientreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidenceindex"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fptriage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/labplan"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mutation"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mutationaudit"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/normaudit"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permdiff"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permtrend"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/planlint"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replayplan"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/telemetrybola"
)

// Offline operator tools for the proof core: lint a
// matrix plan before any traffic exists, and turn a
// matrix JSON result into a client Markdown report.

func cmdPlanLint(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r plan-lint <plan.json> [...]"
	if len(argv) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	exit := 0
	for _, path := range argv {
		raw, err := readBounded(path, 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read plan: %s\n", errNoEcho(err, path))
			return 2
		}
		plan, err := planlint.Parse(raw)
		if err != nil {
			fmt.Fprintf(stdout, "plan: INVALID — %s\n", errNoEcho(err, path))
			exit = 2
			continue
		}
		problems := planlint.Lint(plan)
		if len(problems) == 0 {
			fmt.Fprintf(stdout, "plan: OK (%d checks, no problems)\n", len(plan.Checks))
			continue
		}
		for _, p := range problems {
			fmt.Fprintf(stdout, "plan: %s [%s] %s\n", p.Severity, p.Check, p.Message)
		}
		if planlint.HasErrors(problems) {
			exit = 2
		} else if exit == 0 {
			exit = 3 // warnings only
		}
	}
	return exit
}

// normalizeValueFlags rewrites --name=value into
// --name value for the named value flags and refuses
// duplicate flags plus empty or flag-like values, so a
// repeated flag never silently overwrites the first and
// a missing value never swallows the next flag (wave 8;
// parseFlags gained the same rules in wave 12, but this
// normaliser stays stricter on glued flag-like values).
// Unknown arguments pass
// through untouched for parseFlags to refuse with usage;
// their values are never echoed.
func normalizeValueFlags(argv, valueFlags []string, usage string, stderr io.Writer) ([]string, bool) {
	known := map[string]bool{}
	for _, f := range valueFlags {
		known[f] = true
	}
	seen := map[string]bool{}
	var out []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		name, value, glued := strings.Cut(arg, "=")
		switch {
		case glued && known[name]:
			if seen[name] || value == "" || strings.HasPrefix(value, "--") {
				fmt.Fprintln(stderr, usage)
				return nil, false
			}
			seen[name] = true
			out = append(out, name, value)
		case known[arg]:
			if seen[arg] || i+1 >= len(argv) ||
				argv[i+1] == "" || strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, usage)
				return nil, false
			}
			seen[arg] = true
			out = append(out, arg, argv[i+1])
			i++
		default:
			out = append(out, arg)
		}
	}
	return out, true
}

func cmdMatrixReport(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r matrix-report --owner <label> --as <label> --in <matrix.json> [--out <report.md>]"
	argv, ok := normalizeValueFlags(argv,
		[]string{"--owner", "--as", "--in", "--out", "--format"}, usage, stderr)
	if !ok {
		return 2
	}
	fs, ok := parseFlags(argv, []string{"--owner", "--as", "--in", "--out", "--format"}, nil, usage, stderr)
	if !ok {
		return 2
	}
	if !fs.require("--owner", "--as", "--in") {
		return 2
	}
	raw, err := readBounded(fs.values["--in"], 32<<20)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read matrix input: %s\n", errNoEcho(err, fs.values["--in"]))
		return 2
	}
	rows, err := matrixreport.ParseRows(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	var md string
	switch fs.values["--format"] {
	case "", "md", "markdown":
		md = matrixreport.Markdown(rows, fs.values["--owner"], fs.values["--as"])
	case "html":
		md = matrixreport.HTML(rows, fs.values["--owner"], fs.values["--as"])
	default:
		fmt.Fprintf(stderr, "ERROR: --format must be md or html\n")
		return 2
	}
	if out := fs.values["--out"]; out != "" {
		if err := writeFileAtomicPerm(out, []byte(md), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write report: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintf(stdout, "matrix report written (%d checks)\n", len(rows))
		return 0
	}
	fmt.Fprint(stdout, md)
	return 0
}

// cmdDraftPlan drafts an authz-matrix plan from the
// owner's recorded exchanges: every object-like URL
// gets read + PUT/PATCH/DELETE checks with restore.
// The draft is a starting point — review it, plant a
// canary, and plan-lint it before any traffic.
func cmdDraftPlan(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r draft-plan --owner <label> [--peer <label>] [--out <plan.json>] <export.json> [...]"
	// Glued forms, duplicates and empty/flag-like
	// values refuse like every other command
	// (lane I 2026-12-31: duplicates silently
	// overwrote, a flag-like value was swallowed).
	argv, ok := normalizeValueFlags(argv,
		[]string{"--owner", "--peer", "--out"}, usage, stderr)
	if !ok {
		return 2
	}
	var owner, peer, out string
	var exports []string
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--owner", "--peer", "--out":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			i++
			if argv[i-1] == "--owner" {
				owner = argv[i]
			} else if argv[i-1] == "--peer" {
				peer = argv[i]
			} else {
				out = argv[i]
			}
		default:
			if len(argv[i]) > 0 && argv[i][0] == '-' {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			exports = append(exports, argv[i])
		}
	}
	if owner == "" || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}
	checks := replayplan.DraftWithPeer(exchanges, owner, peer)
	plan := struct {
		Checks []replayplan.DraftCheck `json:"checks"`
	}{Checks: checks}
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	raw = append(raw, '\n')
	if out != "" {
		if err := writeFileAtomicPerm(out, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write draft plan: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintf(stdout, "draft plan written (%d checks) — review, plant a canary, then plan-lint it\n",
			len(checks))
		return 0
	}
	fmt.Fprint(stdout, string(raw))
	return 0
}

// cmdLabRecipes prints the documented canary-planting
// recipes for the lab targets. Recipes are data, not
// execution: verify endpoints against the running lab
// before use (labs may be offline or changed).
func cmdLabRecipes(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r lab-recipes [--lab <name>]"
	fs, ok := parseFlags(argv, []string{"--lab"}, nil, usage, stderr)
	if !ok {
		return 2
	}
	shown := 0
	for _, recipe := range labplan.Recipes() {
		if fs.values["--lab"] != "" && fs.values["--lab"] != recipe.Lab {
			continue
		}
		shown++
		fmt.Fprintf(stdout, "%s — %s\n", recipe.Lab, recipe.Name)
		fmt.Fprintf(stdout, "  create: %s %s\n", recipe.CreateMethod, recipe.CreateURLTemplate)
		fmt.Fprintf(stdout, "  create body: %s\n", recipe.CreateBodyTemplate)
		fmt.Fprintf(stdout, "  read: GET %s\n", recipe.ReadURLTemplate)
		for _, check := range recipe.WriteChecks {
			fmt.Fprintf(stdout, "  check %s: %s %s (restore %s)\n",
				check.Name, check.Method, check.URLTemplate, check.RestoreMethod)
		}
		fmt.Fprintf(stdout, "  notes: %s\n", recipe.Notes)
		if problems := labplan.Validate(recipe); len(problems) > 0 {
			for _, problem := range problems {
				fmt.Fprintf(stdout, "  recipe problem: %s\n", problem)
			}
		}
	}
	if shown == 0 {
		fmt.Fprintln(stderr, "ERROR: no recipe for the requested lab")
		return 2
	}
	return 0
}

// cmdEvidenceIndex indexes a directory of evidence
// packs and validates each against the proof contract.
func cmdEvidenceIndex(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r evidence-index [--out <index.md>] <packs-dir>"
	argv, ok := normalizeValueFlags(argv,
		[]string{"--out"}, usage, stderr)
	if !ok {
		return 2
	}
	var out, dir string
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--out":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			i++
			out = argv[i]
		default:
			if len(argv[i]) > 0 && argv[i][0] == '-' {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			if dir != "" {
				// Exactly one packs directory;
				// keeping only the last silently
				// dropped the earlier one
				// (lane I 2026-12-31).
				fmt.Fprintln(stderr, usage)
				return 2
			}
			dir = argv[i]
		}
	}
	if dir == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	entries, err := evidenceindex.Scan(dir)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot scan packs directory: %s\n", errNoEcho(err, dir))
		return 2
	}
	md := evidenceindex.Markdown(entries)
	invalid := 0
	for _, e := range entries {
		if !e.Valid {
			invalid++
		}
	}
	if out != "" {
		if err := writeFileAtomicPerm(out, []byte(md), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write evidence index: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintf(stdout, "evidence index written (%d packs, %d invalid)\n", len(entries), invalid)
	} else {
		fmt.Fprint(stdout, md)
	}
	if invalid > 0 {
		return 3
	}
	return 0
}

// cmdMutatePlan drafts ID-swap mutations of recorded
// owner requests: each mutation replaces the owner
// object ID with another identity's ID at exactly one
// location, for cross-identity replay. Offline: sends
// no traffic.
func cmdMutatePlan(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r mutate-plan --owner-id <id> --other-id <id> [--include-type-confusion] [--out <mutations.json>] <export.json> [...]"
	argv, ok := normalizeValueFlags(argv,
		[]string{"--owner-id", "--other-id", "--out"}, usage, stderr)
	if !ok {
		return 2
	}
	var ownerID, otherID, out string
	includeTypeConfusion := false
	var exports []string
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--include-type-confusion":
			if includeTypeConfusion {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			// Opt-in Relay global-ID type-confusion
			// probes, emitted under their own kind and
			// never auto-confirmable.
			includeTypeConfusion = true
		case "--owner-id", "--other-id", "--out":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			flag := argv[i]
			i++
			switch flag {
			case "--owner-id":
				ownerID = argv[i]
			case "--other-id":
				otherID = argv[i]
			case "--out":
				out = argv[i]
			}
		default:
			if len(argv[i]) > 0 && argv[i][0] == '-' {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			exports = append(exports, argv[i])
		}
	}
	if ownerID == "" || otherID == "" || ownerID == otherID || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}
	type mutationOut struct {
		Kind        string            `json:"kind"`
		Method      string            `json:"method"`
		URL         string            `json:"url"`
		Body        string            `json:"body,omitempty"`
		Headers     map[string]string `json:"headers,omitempty"`
		Description string            `json:"description"`
	}
	mutations := []mutationOut{}
	seenMut := map[string]bool{}
	for _, ex := range exchanges {
		for _, m := range mutation.MutateWithOptions(ex, ownerID, otherID, mutation.Options{IncludeTypeConfusion: includeTypeConfusion}) {
			key := m.Kind + "\x00" + m.Method + "\x00" + m.URL + "\x00" + m.Body
			if seenMut[key] {
				continue
			}
			seenMut[key] = true
			mutations = append(mutations, mutationOut{
				Kind: m.Kind, Method: m.Method, URL: m.URL,
				Body: m.Body, Headers: m.Headers,
				Description: m.Description,
			})
		}
	}
	raw, err := json.MarshalIndent(struct {
		Mutations []mutationOut `json:"mutations"`
	}{Mutations: mutations}, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	raw = append(raw, '\n')
	if out != "" {
		if err := writeFileAtomicPerm(out, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write mutation plan: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintf(stdout, "mutation plan written (%d mutations) — replay each as the other identity, oracle decides\n",
			len(mutations))
		return 0
	}
	fmt.Fprint(stdout, string(raw))
	return 0
}

// cmdClientReport aggregates evidence-pack JSONs (and
// optionally an authz-matrix JSON) into one client-grade
// report: executive summary (confirmed only), per-finding
// proof/remediation/retest, methodology, scope and honest
// limitations. --taxonomy opts in to the finding-taxonomy
// section (both formats): descriptors are completed only
// from what each pack proves, so a horizontal finding
// whose pack records no identifier location renders
// unclassified with the reason shown — use the taxonomy
// command with full descriptors for family labelling.
// Each pack's integrity labelling is established here
// (2026-12-24): a sibling manifest.json is verified with
// packverify.VerifyDir on the pack's directory, and a
// manifest.sig.json beside/inside that directory is
// recorded as present-but-not-verified — no key reaches
// this command, so signature verification (and any
// authenticity claim) stays with verify-pack --signature.
// Offline; sends no traffic.
func cmdClientReport(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r client-report [--title <title>] [--client <name>] [--date <date>] [--matrix <matrix.json>] [--coverage <perm-coverage.json>] [--coverage-diff <perm-diff.json>] [--coverage-trend <perm-trend.json>] [--telemetry <telemetry-bola.json>] [--fp-triage <fp-triage.json>] [--norm-audit <norm-audit.json>] [--mutation-audit <mutation-audit.json>] [--owner <label>] [--as <label>] [--taxonomy] [--format md|html] [--out <report>] <pack.json> [...]"
	argv, ok := normalizeValueFlags(argv,
		[]string{"--title", "--client", "--date", "--matrix", "--coverage", "--coverage-diff", "--coverage-trend", "--telemetry", "--fp-triage", "--norm-audit", "--mutation-audit", "--owner", "--as", "--format", "--out"},
		usage, stderr)
	if !ok {
		return 2
	}
	values := map[string]string{}
	includeTaxonomy := false
	var packPaths []string
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--taxonomy":
			if includeTaxonomy {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			includeTaxonomy = true
		case "--title", "--client", "--date", "--matrix", "--coverage", "--coverage-diff", "--coverage-trend", "--telemetry", "--fp-triage", "--norm-audit", "--mutation-audit", "--owner", "--as", "--format", "--out":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			flag := argv[i]
			i++
			values[flag] = argv[i]
		default:
			if len(argv[i]) > 0 && argv[i][0] == '-' {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			packPaths = append(packPaths, argv[i])
		}
	}
	if len(packPaths) == 0 && values["--matrix"] == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	in := clientreport.Input{
		Title: values["--title"], Client: values["--client"], Date: values["--date"],
		Owner: values["--owner"], AccessedAs: values["--as"],
		IncludeTaxonomy: includeTaxonomy,
	}
	for _, path := range packPaths {
		raw, err := readBounded(path, 64<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read evidence pack: %s\n", errNoEcho(err, path))
			return 2
		}
		pack, err := proofcontract.Parse(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: invalid evidence pack: %s\n", errNoEcho(err, path))
			return 2
		}
		in.Packs = append(in.Packs, pack)
		in.PackIntegrity = append(in.PackIntegrity,
			packIntegrityFor(path))
	}
	if values["--coverage"] != "" {
		raw, err := readBounded(values["--coverage"], 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read coverage input: %s\n", errNoEcho(err, values["--coverage"]))
			return 2
		}
		cov, err := coverageSummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.Coverage = cov
	}
	if values["--coverage-diff"] != "" {
		raw, err := readBounded(values["--coverage-diff"], 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read coverage-diff input: %s\n", errNoEcho(err, values["--coverage-diff"]))
			return 2
		}
		diff, err := coverageDiffSummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.CoverageDiff = diff
	}
	if values["--coverage-trend"] != "" {
		raw, err := readBounded(values["--coverage-trend"], 32<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read coverage-trend input: %s\n", errNoEcho(err, values["--coverage-trend"]))
			return 2
		}
		trend, err := coverageTrendSummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.CoverageTrend = trend
	}
	if values["--telemetry"] != "" {
		raw, err := readBounded(values["--telemetry"], 32<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read telemetry input: %s\n", errNoEcho(err, values["--telemetry"]))
			return 2
		}
		tel, err := telemetrySummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.Telemetry = tel
	}
	if values["--fp-triage"] != "" {
		raw, err := readBounded(values["--fp-triage"], 32<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read fp-triage input: %s\n", errNoEcho(err, values["--fp-triage"]))
			return 2
		}
		fp, err := fpTriageSummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.FPTriage = fp
	}
	if values["--norm-audit"] != "" {
		raw, err := readBounded(values["--norm-audit"], 32<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read norm-audit input: %s\n", errNoEcho(err, values["--norm-audit"]))
			return 2
		}
		na, err := normAuditSummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.NormAudit = na
	}
	if values["--mutation-audit"] != "" {
		raw, err := readBounded(values["--mutation-audit"], 32<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read mutation-audit input: %s\n", errNoEcho(err, values["--mutation-audit"]))
			return 2
		}
		ma, err := mutationAuditSummaryFromJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.MutationAudit = ma
	}
	if values["--matrix"] != "" {
		raw, err := readBounded(values["--matrix"], 32<<20)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read matrix input: %s\n", errNoEcho(err, values["--matrix"]))
			return 2
		}
		rows, err := matrixreport.ParseRows(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		in.Matrix = rows
	}
	report, err := clientreport.Build(in)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	var out string
	switch values["--format"] {
	case "", "md", "markdown":
		out = clientreport.Markdown(report)
	case "html":
		out = clientreport.HTML(report)
	default:
		fmt.Fprintf(stderr, "ERROR: --format must be md or html\n")
		return 2
	}
	if path := values["--out"]; path != "" {
		if err := writeFileAtomicPerm(path, []byte(out), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write client report: %s\n", errNoEcho(err, path))
			return 1
		}
		fmt.Fprintf(stdout, "client report written (%d confirmed finding(s), %d matrix check(s))\n",
			len(report.Findings), len(report.Matrix))
		return 0
	}
	fmt.Fprint(stdout, out)
	return 0
}

// packIntegrityFor establishes the integrity labelling
// for one pack file supplied to client-report. The pack
// directory is the directory holding the pack file: a
// sibling manifest.json there is verified end to end
// with packverify.VerifyDir (hash-chain integrity of the
// pack files only — the manifest is unsigned, so this
// never establishes who produced the pack), and no
// manifest is reported absent rather than assumed. A
// regular manifest.sig.json beside the pack directory
// (its parent) or inside it is recorded as present but
// NOT verified: this command holds no key, the file is
// never opened or read, and a directory, symlink or
// FIFO wearing the name does not count. A signature
// inside a sealed pack directory also makes VerifyDir
// fail (uncovered file); both facts are reported, as in
// evidence-index. Presence in a shared parent directory
// is attributed to every pack under it — it says a
// signature document is there, never that it covers
// this pack.
func packIntegrityFor(packPath string) clientreport.PackIntegrity {
	dir := filepath.Dir(packPath)
	pi := clientreport.PackIntegrity{
		Manifest:  clientreport.ManifestAbsent,
		Signature: clientreport.SignatureAbsent,
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); err == nil {
		if packverify.VerifyDir(dir).Valid {
			pi.Manifest = clientreport.ManifestVerified
		} else {
			pi.Manifest = clientreport.ManifestInvalid
		}
	} else if !os.IsNotExist(err) {
		// Present but uninspectable: fail closed, never
		// report it as absent or verified.
		pi.Manifest = clientreport.ManifestInvalid
	}
	for _, candidate := range []string{
		filepath.Join(filepath.Dir(dir), packsign.SignatureFile),
		filepath.Join(dir, packsign.SignatureFile),
	} {
		if info, err := os.Lstat(candidate); err == nil &&
			info.Mode().IsRegular() {
			pi.Signature = clientreport.SignaturePresentUnverified
			break
		}
	}
	return pi
}

// coverageSummaryFromJSON converts perm-coverage --json
// output into the client report's coverage summary. The
// accounting is re-validated by clientreport.Build; a
// hand-edited coverage file whose arithmetic does not
// hold is refused there, never rendered as coverage.
func coverageSummaryFromJSON(raw []byte) (*clientreport.CoverageSummary, error) {
	rep, err := permcoverage.ParseReport(raw)
	if err != nil {
		return nil, fmt.Errorf("coverage input refused: %w", err)
	}
	s := rep.Summary
	cov := &clientreport.CoverageSummary{
		Planned: s.Planned, ExecutedRows: s.ExecutedRows,
		Untested: s.Untested, CoveragePercent: s.CoveragePercent,
		Confirmed: s.Confirmed, Candidate: s.Candidate,
		NotConfirmed: s.NotConfirmed, Inconclusive: s.Inconclusive,
		Demoted: s.Demoted, Conflicting: s.Conflicting,
		ExpectedAccess: s.ExpectedAccess, UnknownExecs: s.UnknownExecs,
		UntestableOps: s.UntestableOps, Complete: s.Complete,
	}
	for _, r := range rep.Untested {
		cov.UntestedRows = append(cov.UntestedRows, fmt.Sprintf(
			"[%s %s] %s %s owner=%s accessed-as=%s",
			r.Row.Tier, r.Row.Class, r.Row.Method, r.Row.Path,
			r.Row.Owner, r.Row.AccessedAs))
	}
	return cov, nil
}

// coverageDiffSummaryFromJSON converts perm-diff --json
// output into the client report's coverage-change
// summary. permdiff.ParseDiff strictly parses and
// recounts the diff first; a hand-edited diff whose
// headline counts disagree with its change list is
// refused, never rendered as coverage change.
func coverageDiffSummaryFromJSON(raw []byte) (*clientreport.CoverageDiffSummary, error) {
	d, err := permdiff.ParseDiff(raw)
	if err != nil {
		return nil, fmt.Errorf("coverage-diff input refused: %w", err)
	}
	sum := &clientreport.CoverageDiffSummary{
		BaselinePlanned: d.BaselinePlanned, CurrentPlanned: d.CurrentPlanned,
		BaselineExecuted: d.BaselineExecuted, CurrentExecuted: d.CurrentExecuted,
		BaselineCoverage: d.BaselineCoverage, CurrentCoverage: d.CurrentCoverage,
		Regressions: d.Regressions, Improvements: d.Improvements,
		Ambiguous: d.Ambiguous, Drift: d.Drift, Added: d.Added,
		AddedUntested: d.AddedUntested, Removed: d.Removed,
		NewConfirmed: d.NewConfirmed, GateEvaluated: d.Gate.Evaluated,
		GateTripped: d.Gate.Tripped, GateReasons: d.Gate.Reasons,
	}
	for _, ch := range d.Changes {
		sum.ChangeLines = append(sum.ChangeLines, fmt.Sprintf(
			"[%s] %s %s owner=%s accessed-as=%s %s -> %s — %s",
			ch.Kind, ch.Method, ch.Path, ch.Owner, ch.AccessedAs,
			stateOrDash(ch.BaselineState), stateOrDash(ch.CurrentState), ch.Reason))
	}
	return sum, nil
}

func stateOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// coverageTrendSummaryFromJSON converts perm-trend --json
// after strict ParseTrend recount; hand-edited refused.
func coverageTrendSummaryFromJSON(raw []byte) (*clientreport.CoverageTrendSummary, error) {
	t, err := permtrend.ParseTrend(raw)
	if err != nil {
		return nil, fmt.Errorf("coverage-trend input refused: %w", err)
	}
	sum := &clientreport.CoverageTrendSummary{
		Snapshots: len(t.Snapshots), FinalCoverage: t.FinalCoverage,
		MinCoverage: t.MinCoverage, MaxCoverage: t.MaxCoverage,
		CoverageDrops: t.CoverageDrops, Sawtooth: t.Sawtooth,
		Regressions: t.TotalRegressions, Improvements: t.TotalImprovements,
		NewConfirmed: t.TotalNewConfirmed, FlappingRows: t.FlappingRows,
		ConfirmedFlaps: t.ConfirmedFlaps, CoverageFlaps: t.CoverageFlaps,
		EverConfirmed: t.EverConfirmedRows, FinalConfirmed: t.FinalConfirmedRows,
		StateChangingEver: t.StateChangingEverConfirmed, StateChangingFinal: t.StateChangingFinalConfirmed,
		GateEvaluated: t.Gate.Evaluated, GateTripped: t.Gate.Tripped, GateReasons: t.Gate.Reasons,
	}
	for _, h := range t.Histories {
		if !h.ConfirmedFlap && !h.CoverageFlap {
			continue
		}
		kind := "coverage"
		if h.ConfirmedFlap {
			kind = "confirmed"
		}
		sum.FlapLines = append(sum.FlapLines, fmt.Sprintf(
			"[%s] %s %s owner=%s accessed-as=%s states=%s",
			kind, h.Method, h.Path, h.Owner, h.AccessedAs, strings.Join(h.States, " -> ")))
	}
	return sum, nil
}

// telemetrySummaryFromJSON converts telemetry-bola
// --json after strict ParseReport recount.
func telemetrySummaryFromJSON(raw []byte) (*clientreport.TelemetrySummary, error) {
	rep, err := telemetrybola.ParseReport(raw)
	if err != nil {
		return nil, fmt.Errorf("telemetry input refused: %w", err)
	}
	sum := &clientreport.TelemetrySummary{
		Total: rep.Total, Violations: rep.Violations, ReadViolations: rep.ReadViolations,
		StateChanging: rep.StateChanging, ExpectedOwn: rep.ExpectedOwn, ExpectedShared: rep.ExpectedShared,
		Public: rep.Public, Refused: rep.Refused, Inconclusive: rep.Inconclusive,
		DistinctReaders: rep.DistinctReaders, DistinctOwners: rep.DistinctOwners,
		GateTripped: rep.Gate.Tripped, GateReasons: rep.Gate.Reasons,
	}
	for _, e := range rep.Enumeration {
		if e.Flagged {
			sum.EnumFlagged++
		}
	}
	for _, r := range rep.Rows {
		if r.Verdict == "violation" && len(sum.ViolationLines) < 50 {
			sum.ViolationLines = append(sum.ViolationLines, fmt.Sprintf("#%d %s %s object %s reader %s owner %s status %d state_changing=%v",
				r.Index, r.Method, r.Path, r.ObjectID, r.Reader, r.Owner, r.Status, r.StateChanging))
		}
	}
	return sum, nil
}

// fpTriageSummaryFromJSON converts fp-triage --json
// after strict ParseReport recount (CLI 204).
func fpTriageSummaryFromJSON(raw []byte) (*clientreport.FPTriageSummary, error) {
	rep, err := fptriage.ParseReport(raw)
	if err != nil {
		return nil, fmt.Errorf("fp-triage input refused: %w", err)
	}
	sum := &clientreport.FPTriageSummary{
		Total: rep.Total, Confirmed: rep.Confirmed, StateChanging: rep.StateChanging,
		Public: rep.Public, EmptyRedacted: rep.EmptyRedacted, SessionAlias: rep.SessionAlias,
		Enforced: rep.Enforced, Inconclusive: rep.Inconclusive,
		GateTripped: rep.Gate.Tripped, GateReasons: rep.Gate.Reasons,
	}
	for _, r := range rep.Rows {
		if r.Verdict == "confirmed_leak" && len(sum.ConfirmedLines) < 50 {
			sum.ConfirmedLines = append(sum.ConfirmedLines, fmt.Sprintf("#%d %s %s owner %s attacker %s markers %d/%d state_changing=%v",
				r.Index, r.Method, r.Path, r.Owner, r.Attacker, r.MarkersInAtk, r.MarkersTotal, r.StateChanging))
		}
	}
	return sum, nil
}

// normAuditSummaryFromJSON converts norm-audit --json
// after strict ParseReport recount (CLI 205).
func normAuditSummaryFromJSON(raw []byte) (*clientreport.NormAuditSummary, error) {
	rep, err := normaudit.ParseReport(raw)
	if err != nil {
		return nil, fmt.Errorf("norm-audit input refused: %w", err)
	}
	sum := &clientreport.NormAuditSummary{
		Total: rep.Total, Dangerous: rep.Dangerous, Risky: rep.Risky,
		Safe: rep.Safe, Unexplained: rep.Unexplained, Inconclusive: rep.Inconclusive,
		GateTripped: rep.Gate.Tripped, GateReasons: rep.Gate.Reasons,
	}
	for _, r := range rep.Rows {
		if r.Verdict == "dangerous_normalisation" && len(sum.DangerousLine) < 50 {
			sum.DangerousLine = append(sum.DangerousLine, fmt.Sprintf("#%d %s %s owner %s attacker %s dangerous paths %s",
				r.Index, r.Method, r.Path, r.Owner, r.Attacker, strings.Join(r.DangerousPaths, ",")))
		}
	}
	return sum, nil
}

// mutationAuditSummaryFromJSON converts mutation-audit
// --json after strict ParseReport recount (CLI 206).
func mutationAuditSummaryFromJSON(raw []byte) (*clientreport.MutationAuditSummary, error) {
	rep, err := mutationaudit.ParseReport(raw)
	if err != nil {
		return nil, fmt.Errorf("mutation-audit input refused: %w", err)
	}
	sum := &clientreport.MutationAuditSummary{
		Total: rep.Total, Confirmed: rep.Confirmed, Enforced: rep.Enforced,
		SpecBehaviour: rep.SpecBehaviour, AcceptedNoEffect: rep.AcceptedNoEffect,
		AlreadyAccessible: rep.AlreadyAccessible, Inconclusive: rep.Inconclusive,
		GateTripped: rep.Gate.Tripped, GateReasons: rep.Gate.Reasons,
	}
	for _, r := range rep.Rows {
		if r.Verdict == "confirmed" && len(sum.ConfirmedLine) < 50 {
			sum.ConfirmedLine = append(sum.ConfirmedLine, fmt.Sprintf("#%d %s %s owner %s attacker %s baseline %d mutated %d marker %v state_effect %v",
				r.Index, r.Kind, r.Path, r.Owner, r.Attacker, r.BaselineStatus, r.MutatedStatus, r.MarkerInMutated, r.StateEffect))
		}
	}
	return sum, nil
}
