package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bfla"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canaryfile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/findingstore"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/planlint"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// authz-matrix runs a plan of read, write/delete
// state-verification and function-level (BFLA) checks
// and prints the authorization matrix a client report
// needs: every method, every verdict, cleanup state,
// and time. Research steering (2026-12-15): the common
// partial fix is a patched read handler with forgotten
// write/delete handlers — the matrix makes that gap
// visible in one table instead of one command per
// method. Function checks (2026-12-16) add the
// vertical axis to the same table: a privileged
// request replayed as the low-privilege identity via
// internal/bfla, judged by the same deterministic
// proof rules as verify-action.

type matrixCheck struct {
	Name          string   `json:"name"`
	Kind          string   `json:"kind,omitempty"` // "write" (default), "read" or "function"
	ReadURL       string   `json:"read_url"`
	ReadMethod    string   `json:"read_method,omitempty"` // GET (default) or POST for a GraphQL query snapshot
	ReadBody      string   `json:"read_body,omitempty"`   // GraphQL query envelope when read_method=POST
	WriteMethod   string   `json:"write_method"`
	WriteURL      string   `json:"write_url"`
	WriteBody     string   `json:"write_body,omitempty"`
	RestoreMethod string   `json:"restore_method,omitempty"`
	RestoreURL    string   `json:"restore_url,omitempty"`
	RestoreBody   string   `json:"restore_body,omitempty"`
	MarkerFile    string   `json:"marker_file,omitempty"` // overrides --marker-file
	PostReads     int      `json:"post_reads,omitempty"`  // settle polling, cap 5
	SettleMS      int      `json:"settle_ms,omitempty"`   // settle delay, cap 10000
	SharedWith    []string `json:"shared_with,omitempty"` // identities legitimately sharing this object/function

	// Function-kind fields: the recorded privileged
	// request plus its proof expectation. Admin/As name
	// identities from the identities file, defaulting
	// to the matrix --owner (admin baseline) and --as
	// (low-privilege). Restore*/MarkerFile above are
	// shared with the other kinds.
	URL            string `json:"url,omitempty"`
	Method         string `json:"method,omitempty"` // defaults to GET
	Body           string `json:"body,omitempty"`
	ExpectContains string `json:"expect_contains,omitempty"`
	ExpectAbsent   string `json:"expect_absent,omitempty"`
	VerifyURL      string `json:"verify_url,omitempty"`
	Admin          string `json:"admin,omitempty"`
	As             string `json:"as,omitempty"`

	// Markerless-delete fields (2026-12-21).
	ObjectToken       string `json:"object_token,omitempty"`
	ControlToken      string `json:"control_token,omitempty"`
	SecondWriteURL    string `json:"second_write_url,omitempty"`
	SecondObjectToken string `json:"second_object_token,omitempty"`
}

type matrixPlan struct {
	Checks []matrixCheck `json:"checks"`
}

type matrixRow struct {
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"` // read|write|function
	// Owner/AccessedAs/Path (2026-12-26) let a matrix
	// --json-out record feed perm-coverage directly:
	// the tuple matches a permplan row (concrete path
	// against the plan template). Path is the URL path
	// only — no host, no query. Field order mirrors
	// matrixreport.Row (direct conversion).
	Owner           string `json:"owner,omitempty"`
	AccessedAs      string `json:"accessed_as,omitempty"`
	Path            string `json:"path,omitempty"`
	Method          string `json:"method"`
	Verdict         string `json:"verdict"`
	Class           string `json:"class,omitempty"`
	Rule            string `json:"rule,omitempty"` // oracle rule that decided
	Reportable      bool   `json:"reportable"`
	Candidate       bool   `json:"candidate,omitempty"`
	CleanupVerified bool   `json:"cleanup_verified"`
	Detail          string `json:"detail"`
	DurationMillis  int64  `json:"duration_ms"`
}

func cmdAuthzMatrix(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r authz-matrix --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] [--marker-file <path>] --plan <plan.json> [--json-out <file>]"
	fs, ok := parseFlags(argv,
		[]string{"--identities", "--owner", "--as", "--allow", "--marker-file", "--plan", "--json-out", "--workers", "--md-out", "--store"},
		[]string{"--allow-writes"}, usage, stderr)
	if !ok {
		return 2
	}
	if !fs.require("--identities", "--owner", "--as", "--plan") {
		return 2
	}
	if !fs.bools["--allow-writes"] {
		fmt.Fprintln(stderr, "ERROR: the matrix sends state-changing traffic; pass --allow-writes to opt in explicitly")
		return 2
	}
	ownerLabel, asLabel := fs.values["--owner"], fs.values["--as"]
	if ownerLabel == asLabel {
		fmt.Fprintln(stderr, "ERROR: --owner and --as must differ")
		return 2
	}
	rawPlan, err := os.ReadFile(fs.values["--plan"])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: read plan: %s\n", errNoEcho(err, fs.values["--plan"]))
		return 2
	}
	lintPlan, err := planlint.Parse(rawPlan)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: plan is not valid: %v\n", err)
		return 2
	}
	problems := planlint.Lint(lintPlan)
	for _, problem := range problems {
		fmt.Fprintf(stderr, "plan %s [%s]: %s\n", problem.Severity, problem.Check, problem.Message)
	}
	if planlint.HasErrors(problems) {
		fmt.Fprintln(stderr, "ERROR: plan failed lint; no traffic sent")
		return 2
	}
	var plan matrixPlan
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		fmt.Fprintf(stderr, "ERROR: plan is not valid JSON: %v\n", err)
		return 2
	}
	// Marker file is required unless every check is
	// markerless-delete (composite-token proof).
	if fs.values["--marker-file"] == "" {
		for _, check := range plan.Checks {
			// A check declared shared with the
			// accessed-as identity sends no traffic
			// and needs no marker.
			sharedAs := asLabel
			if strings.EqualFold(strings.TrimSpace(check.Kind), "function") &&
				strings.TrimSpace(check.As) != "" {
				sharedAs = strings.TrimSpace(check.As)
			}
			declaredShared := false
			for _, who := range check.SharedWith {
				if strings.EqualFold(strings.TrimSpace(who), sharedAs) {
					declaredShared = true
				}
			}
			if !declaredShared &&
				!strings.EqualFold(strings.TrimSpace(check.Kind), "markerless-delete") &&
				strings.TrimSpace(check.MarkerFile) == "" {
				fmt.Fprintln(stderr, "ERROR: --marker-file is required unless every check is markerless-delete")
				return 2
			}
		}
	}
	// Load the identities file once: function checks
	// may name their own admin/as identities from it.
	allIdentities, err := identities.LoadIdentities(fs.values["--identities"])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, fs.values["--identities"]))
		return 2
	}
	byLabel := make(map[string]models.Identity, len(allIdentities))
	for _, id := range allIdentities {
		byLabel[id.Label] = id
	}
	owner, ok := byLabel[ownerLabel]
	if !ok {
		fmt.Fprintf(stderr, "ERROR: identity %q not in the identities file\n", ownerLabel)
		return 2
	}
	as, ok := byLabel[asLabel]
	if !ok {
		fmt.Fprintf(stderr, "ERROR: identity %q not in the identities file\n", asLabel)
		return 2
	}
	engine := fs.engine(true)

	// Shared declarations are validated as a batch
	// before any traffic: a shared_with label that is
	// not in the identities file is almost certainly a
	// typo, and silently not matching it would leave
	// the shared-object false positive in place.
	for _, check := range plan.Checks {
		for _, who := range check.SharedWith {
			if _, ok := byLabel[who]; !ok {
				// Identity labels may differ in case in
				// the file; accept a case-insensitive hit.
				found := false
				for label := range byLabel {
					if strings.EqualFold(label, who) {
						found = true
						break
					}
				}
				if !found {
					fmt.Fprintf(stderr, "ERROR: check %q: shared_with identity %q not in the identities file (no traffic sent)\n", check.Name, who)
					return 2
				}
			}
		}
	}

	// Function checks are validated as a batch before
	// any traffic: unknown admin/as labels, admin == as,
	// declared-role mismatches and out-of-scope URLs
	// refuse the whole run, so a mislabelled plan never
	// sends the earlier checks first and fails halfway.
	for _, check := range plan.Checks {
		if !strings.EqualFold(strings.TrimSpace(check.Kind), "function") {
			continue
		}
		admin, low, err := resolveFunctionIdentities(check, owner, as, byLabel)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: check %q: %v (no traffic sent)\n", check.Name, err)
			return 2
		}
		if err := identities.CheckFunctionRoles(admin, low); err != nil {
			fmt.Fprintf(stderr, "ERROR: check %q: %v (no traffic sent)\n", check.Name, err)
			return 2
		}
		for _, u := range []string{check.URL, check.VerifyURL, check.RestoreURL} {
			if strings.TrimSpace(u) == "" {
				continue
			}
			if err := engine.CheckScope(strings.ReplaceAll(u, "{{marker}}", "b0la-marker")); err != nil {
				fmt.Fprintf(stderr, "ERROR: check %q: %v (no traffic sent)\n", check.Name, err)
				return 2
			}
		}
	}

	fmt.Fprintln(stdout, "Authorization matrix — read/write state verification + function-level checks (deterministic proof only)")
	fmt.Fprintf(stdout, "  owner: %s  accessed-as: %s  checks: %d\n", ownerLabel, asLabel, len(plan.Checks))
	fmt.Fprintln(stdout, "  check | method | verdict | class | reportable | cleanup | ms")

	workers := 1
	if v := fs.values["--workers"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 16 {
			fmt.Fprintln(stderr, "ERROR: --workers must be between 1 and 16")
			return 2
		}
		workers = n
	}
	// Checks run concurrently when --workers > 1 (speed
	// requirement); the shared engine rate limiter still
	// bounds total traffic, and rows keep plan order.
	// Checks against the SAME canary object must stay
	// sequential (workers=1): parallel writes to one
	// object would corrupt each other's pre/post state.
	rows := make([]matrixRow, len(plan.Checks))
	if workers == 1 {
		// Sequential in plan order: checks against one
		// canary object depend on each other's cleanup.
		for i, check := range plan.Checks {
			rows[i] = runMatrixCheck(engine, owner, as, ownerLabel, check, fs.values["--marker-file"], byLabel)
		}
	} else {
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup
		for i, check := range plan.Checks {
			wg.Add(1)
			go func(i int, check matrixCheck) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				rows[i] = runMatrixCheck(engine, owner, as, ownerLabel, check, fs.values["--marker-file"], byLabel)
			}(i, check)
		}
		wg.Wait()
	}
	reportable, candidates, inconclusive := 0, 0, 0
	for _, row := range rows {
		switch {
		case row.Reportable && row.Verdict == string(oracle.Confirmed):
			reportable++
		case row.Candidate && row.Verdict == string(oracle.Confirmed):
			candidates++
		case row.Verdict == string(oracle.Inconclusive):
			inconclusive++
		}
		fmt.Fprintf(stdout, "  %s | %s | %s | %s | %v | %v | %d\n",
			row.Name, row.Method, row.Verdict,
			classOrDash(honestClass(oracle.Verdict(row.Verdict), oracle.Class(row.Class))),
			row.Reportable && row.Verdict == string(oracle.Confirmed),
			row.CleanupVerified, row.DurationMillis)
		fmt.Fprintf(stdout, "    %s\n", row.Detail)
	}
	fmt.Fprintf(stdout, "  reportable findings: %d  candidates (confirmed once): %d  inconclusive: %d  total: %d\n",
		reportable, candidates, inconclusive, len(rows))
	if out := fs.values["--md-out"]; out != "" {
		reportRows := make([]matrixreport.Row, len(rows))
		for i, r := range rows {
			reportRows[i] = matrixreport.Row(r)
		}
		md := matrixreport.Markdown(reportRows, ownerLabel, asLabel)
		if err := writeFileAtomicPerm(out, []byte(md), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write md-out: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintln(stdout, "  matrix report written")
	}
	if out := fs.values["--json-out"]; out != "" {
		raw, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		if err := writeFileAtomicPerm(out, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write json-out: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintln(stdout, "  matrix JSON written")
	}
	if storePath := fs.values["--store"]; storePath != "" {
		store := &findingstore.Store{}
		if raw, err := os.ReadFile(storePath); err == nil {
			if err := store.Load(raw); err != nil {
				fmt.Fprintf(stderr, "ERROR: finding store: %s\n", errNoEcho(err, storePath))
				return 1
			}
		}
		newFindings := 0
		for i, row := range rows {
			if !row.Reportable {
				continue
			}
			f := findingstore.Finding{
				Title: row.Name, Class: row.Class, OwnerLabel: ownerLabel,
				AccessedAs: asLabel, Method: row.Method,
				URL: plan.Checks[i].WriteURL, Reportable: true,
			}
			if strings.EqualFold(strings.TrimSpace(plan.Checks[i].Kind), "function") {
				// A function finding's "owner" is the
				// admin baseline identity.
				if plan.Checks[i].Admin != "" {
					f.OwnerLabel = plan.Checks[i].Admin
				}
				if plan.Checks[i].As != "" {
					f.AccessedAs = plan.Checks[i].As
				}
				f.URL = plan.Checks[i].URL
			}
			if f.URL == "" {
				f.URL = plan.Checks[i].ReadURL
			}
			if store.Add(f) {
				newFindings++
				fmt.Fprintf(stdout, "  NEW finding: %s\n", row.Name)
			} else {
				fmt.Fprintf(stdout, "  known finding (already in store): %s\n", row.Name)
			}
		}
		raw, err := store.Save()
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		if err := writeFileAtomic0600(storePath, raw); err != nil {
			fmt.Fprintf(stderr, "ERROR: write store: %s\n", errNoEcho(err, storePath))
			return 1
		}
		fmt.Fprintf(stdout, "  finding store: %d new, %d total\n", newFindings, store.Len())
	}
	switch {
	case reportable > 0:
		return 1
	case candidates > 0 || inconclusive > 0:
		return 3
	default:
		return 0
	}
}

// honestClass is the class a verdict may print/export:
// only CONFIRMED earns a finding class. The oracle keeps
// the would-be class internally on INCONCLUSIVE (and some
// NOT_CONFIRMED) decisions; printing or exporting it
// beside a non-confirmed verdict reads like a finding
// (wave8A: matrix/action/write cleared it only beside
// NOT_CONFIRMED, so INCONCLUSIVE leaked it; wave19A:
// replay_cmd had the same leftover and now uses this).
func honestClass(verdict oracle.Verdict, class oracle.Class) string {
	if verdict != oracle.Confirmed {
		return ""
	}
	return string(class)
}

func classOrDash(c string) string {
	if c == "" {
		return "-"
	}
	return c
}

// resolveFunctionIdentities picks a function check's
// admin/low pair: per-check admin/as labels from the
// identities file when given, else the matrix owner
// (admin baseline) and --as (low-privilege).
func resolveFunctionIdentities(check matrixCheck, owner, as models.Identity, byLabel map[string]models.Identity) (admin, low models.Identity, err error) {
	admin, low = owner, as
	if check.Admin != "" {
		id, ok := byLabel[check.Admin]
		if !ok {
			return admin, low, fmt.Errorf("admin identity %q not in identities file", check.Admin)
		}
		admin = id
	}
	if check.As != "" {
		id, ok := byLabel[check.As]
		if !ok {
			return admin, low, fmt.Errorf("as identity %q not in identities file", check.As)
		}
		low = id
	}
	if admin.Label == low.Label {
		return admin, low, fmt.Errorf("admin and as must differ (both %q)", admin.Label)
	}
	return admin, low, nil
}

func runMatrixCheck(engine *replay.Engine, owner, as models.Identity, ownerLabel string, check matrixCheck, defaultMarkerFile string, byLabel map[string]models.Identity) matrixRow {
	start := time.Now()
	kind := strings.ToLower(strings.TrimSpace(check.Kind))
	if kind == "" {
		kind = "write"
	}
	row := matrixRow{Name: check.Name, Kind: kind, Method: strings.ToUpper(check.WriteMethod),
		Owner: ownerLabel, AccessedAs: as.Label, Path: matrixCheckPath(check, kind)}
	if sharedRow, shared := matrixSharedRow(check, kind, as, row, start); shared {
		return sharedRow
	}
	if kind == "function" {
		return runMatrixFunctionCheck(engine, owner, as, check, defaultMarkerFile, byLabel, row, start)
	}
	if kind == "markerless-delete" {
		return runMatrixMarkerlessCheck(engine, owner, as, ownerLabel, check, row, start)
	}
	if row.Name == "" {
		row.Name = row.Method + " " + models.RedactURL(check.WriteURL)
	}
	markerFile := check.MarkerFile
	if markerFile == "" {
		markerFile = defaultMarkerFile
	}
	marker, err := canaryfile.Read(markerFile)
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "marker file unreadable or invalid: " + errNoEcho(err, markerFile)
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	if strings.EqualFold(check.Kind, "read") {
		return runMatrixReadCheck(engine, owner, as, ownerLabel, check, marker, row, start)
	}
	read := jsonExchange(ownerLabel, matrixReadMethod(check), check.ReadURL, check.ReadBody)
	write := jsonExchange(ownerLabel, row.Method, check.WriteURL, check.WriteBody)
	var restore *models.Exchange
	if check.RestoreURL != "" {
		method := strings.ToUpper(check.RestoreMethod)
		if method == "" {
			method = "PUT"
		}
		r := jsonExchange(ownerLabel, method, check.RestoreURL,
			strings.ReplaceAll(check.RestoreBody, "{{marker}}", marker))
		restore = &r
	}
	run := func() (stateverify.Result, error) {
		return stateverify.Run(context.Background(), stateverify.Input{
			Engine: engine, Owner: owner, As: as, Marker: marker,
			Read: read, Write: write, Restore: restore,
			PostReads: check.PostReads, SettleDelay: time.Duration(check.SettleMS) * time.Millisecond,
		})
	}
	res, err := run()
	row.DurationMillis = time.Since(start).Milliseconds()
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: " + err.Error()
		return row
	}
	row.Verdict = string(res.Decision.Verdict)
	row.Class = honestClass(res.Decision.Verdict, res.Decision.Class)
	row.Rule = res.Decision.Rule
	row.CleanupVerified = res.CleanupVerified
	row.Detail = res.Decision.Reason + " | cleanup: " + res.CleanupDetail
	if res.Decision.Verdict != oracle.Confirmed {
		return row
	}
	if restore == nil || !res.CleanupVerified {
		row.Candidate = true
		row.Detail += " | candidate only: no second clean run possible (re-plant or supply restore)"
		return row
	}
	second, err := run()
	row.DurationMillis = time.Since(start).Milliseconds()
	if err != nil {
		row.Candidate = true
		row.Detail += " | second clean run refused: " + err.Error()
		return row
	}
	decision := confirmTwiceBound(res.Decision, second.Decision, res.Write.Exchange, second.Write.Exchange)
	// The combined verdict replaces run 1's: a write not
	// reproduced on the second clean run is INCONCLUSIVE,
	// and must not keep run 1's CONFIRMED verdict, class,
	// candidate flag or confirmed-reason detail.
	row.Verdict = string(decision.Verdict)
	row.Class = honestClass(decision.Verdict, decision.Class)
	row.Rule = decision.Rule
	row.Reportable = decision.Reportable
	row.Candidate = decision.Verdict == oracle.Confirmed && !decision.Reportable
	row.CleanupVerified = second.CleanupVerified
	row.Detail = decision.Reason + " | cleanup: " + second.CleanupDetail
	return row
}

// matrixSharedRow downgrades a check whose plan
// declares the object/function legitimately shared
// with the accessed-as identity (function checks: the
// low-privilege identity, per-check as or matrix --as).
// No traffic is sent: a sharee's legitimate access is
// indistinguishable from BOLA/BFLA by response alone,
// and sending a write/delete against a shared object
// to "prove" it would mutate shared state for an
// inconclusive verdict. A declaration naming only
// other identities changes nothing.
func matrixSharedRow(check matrixCheck, kind string, as models.Identity, row matrixRow, start time.Time) (matrixRow, bool) {
	accessedAs := as.Label
	if kind == "function" && strings.TrimSpace(check.As) != "" {
		accessedAs = strings.TrimSpace(check.As)
	}
	for _, who := range check.SharedWith {
		if !strings.EqualFold(strings.TrimSpace(who), accessedAs) {
			continue
		}
		switch kind {
		case "function":
			row.Method = strings.ToUpper(strings.TrimSpace(check.Method))
			if row.Method == "" {
				row.Method = "GET"
			}
		case "markerless-delete":
			row.Method = "DELETE"
		case "read":
			row.Method = matrixReadMethod(check)
		}
		if row.Name == "" {
			row.Name = row.Method + " shared check"
		}
		row.Verdict = string(oracle.Inconclusive)
		row.Class = ""
		row.Rule = oracle.RuleSharedBaseline
		row.Reportable = false
		row.Candidate = false
		row.CleanupVerified = true
		row.Detail = fmt.Sprintf("declared shared with %s in the plan (shared_with); legitimate sharee access is indistinguishable from unauthorized access by response alone, so no traffic was sent and nothing needs cleanup", accessedAs)
		row.DurationMillis = time.Since(start).Milliseconds()
		return row, true
	}
	return row, false
}

// runMatrixReadCheck is the read half of the matrix:
// the owner's canary read replayed as the other
// identity twice, judged by the read oracle with the
// reflection/public/cache controls. One matrix then
// shows read and write enforcement side by side.
func runMatrixReadCheck(engine *replay.Engine, owner, as models.Identity, ownerLabel string, check matrixCheck, marker string, row matrixRow, start time.Time) matrixRow {
	row.Method = matrixReadMethod(check)
	if row.Method != "GET" && row.Method != "POST" && row.Method != "QUERY" {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: read_method must be GET, POST (GraphQL query) or QUERY"
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	if strings.TrimSpace(check.ReadBody) != "" && !stateverify.IsSafeReadBody(check.ReadMethod, check.ReadBody) {
		// A read check must never execute a mutation as
		// the other identity and call it a read.
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: read_body is not a safe read body (GraphQL query or QUERY filter)"
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	registry := canary.NewRegistry()
	_ = registry.Register(canary.Canary{Marker: marker, OwnerLabel: ownerLabel, SourceEndpoint: check.ReadURL})
	read := jsonExchange(ownerLabel, matrixReadMethod(check), check.ReadURL, check.ReadBody)
	// Owner baseline first (2026-12-16): proves the
	// canary object is still readable by its owner and
	// gives the oracle a known-good status, so a
	// cross-identity refusal 4xx (Juice Shop 400) is
	// judged NOT_CONFIRMED instead of INCONCLUSIVE.
	// Owner private values are extracted from the same
	// baseline body (FP-killer wave): a read check can
	// then confirm on the owner's email/coordinates
	// even when the canary marker itself is not in the
	// cross-identity response. If the owner baseline
	// carries neither the marker nor any private value,
	// the check cannot decide and no cross traffic is
	// sent.
	// Read-URL carrier gate (2026-12-21 reviewer): a
	// hand-written read check must not smuggle a write
	// through the URL — destructive/state action segment
	// or _method/GraphQL carrier parameters refuse
	// before any traffic, lint or no lint.
	if reason := readURLCarrierRefusal(check.ReadURL); reason != "" {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: " + reason
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	// Swap checks judge marker-only: the baseline object
	// of a child-swap is the PEER's object, so private
	// values extracted from it are the peer's own and
	// would manufacture proof (reviewer finding).
	swapCheck := strings.Contains(check.Name, "-swap-")
	ownerStatus := 0
	ownerBaselineHash := ""
	var privateValues []oracle.PrivateValue
	// QUERY empirical gate baseline: plain owner GET
	// BEFORE any QUERY is sent. A baseline taken from
	// the first QUERY response bakes an idempotent
	// first-QUERY mutation into the baseline and proves
	// nothing. Fail closed when GET baseline unavailable.
	if row.Method == "QUERY" {
		base, err := engine.Replay(context.Background(),
			jsonExchange("owner-baseline", "GET", check.ReadURL, ""), owner)
		if err != nil || base.Exchange.Status < 200 || base.Exchange.Status >= 300 {
			row.Verdict = string(oracle.Inconclusive)
			row.CleanupVerified = false
			row.Detail = "QUERY check refused: plain GET owner baseline unavailable before QUERY traffic; cannot prove QUERY is read-only here"
			row.DurationMillis = time.Since(start).Milliseconds()
			return row
		}
		ownerBaselineHash = oracle.CanonicalHash(base.Exchange.ResponseBody)
	}
	if base, err := engine.Replay(context.Background(),
		jsonExchange("owner-baseline", matrixReadMethod(check), check.ReadURL, check.ReadBody), owner); err == nil {
		ownerStatus = base.Exchange.Status
		privateValues = oracle.ExtractPrivateValues(
			base.Exchange.ResponseBody, check.ReadURL)
		if swapCheck {
			privateValues = nil
		}
		if !strings.Contains(base.Exchange.ResponseBody, marker) &&
			len(privateValues) == 0 {
			row.Verdict = string(oracle.Inconclusive)
			row.Detail = "owner baseline contains neither the canary marker nor any owner private value; check cannot decide"
			row.DurationMillis = time.Since(start).Milliseconds()
			return row
		}
	}
	judge := func(res replay.Result, neg, unauth string, negFailed, unauthFailed bool) oracle.Decision {
		return oracle.Judge(oracle.Input{
			OwnerLabel: ownerLabel, AccessedAs: as.Label,
			Replay: res, Registry: registry,
			PrivateValues:       privateValues,
			NegativeControlBody: neg, UnauthenticatedBody: unauth,
			NegativeControlFailed: negFailed, UnauthenticatedFailed: unauthFailed,
			OwnerStatus: ownerStatus,
		})
	}
	first, err := engine.Replay(context.Background(), read, as)
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: " + err.Error()
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	second, err := engine.Replay(context.Background(), read, as)
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "second run refused: " + err.Error()
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	decision := confirmTwiceBound(judge(first, "", "", false, false), judge(second, "", "", false, false), first.Exchange, second.Exchange)
	if decision.Reportable {
		// Wave 14C fail-closed controls (see replay):
		// an errored/refused/5xx control leg or a missing
		// probe downgrades, never confirms past.
		negBody, negFailed := "", true
		// Probe reflection with whatever decided: the
		// marker, or the deciding private value when the
		// marker is absent from the replayed body in any
		// spelling the oracle accepts.
		probe := marker
		if !oracle.ContainsValue(first.Exchange.ResponseBody, marker) && len(privateValues) > 0 {
			probe = decidingProbe(decision, first.Exchange.ResponseBody, privateValues)
		}
		if probe != "" {
			if u, err := parseControlURL(check.ReadURL, probe); err == nil {
				junk := jsonExchange(ownerLabel, "GET", u, "")
				res, err := engine.Replay(context.Background(), junk, as)
				var negRes *replay.Result
				if err == nil {
					negRes = &res
				}
				negBody, negFailed = controlLegOutcome(negRes, err, true)
			}
		}
		anon := models.Identity{Label: "unauthenticated"}
		unauthRes, unauthErr := engine.Replay(context.Background(), read, anon)
		var unauthPtr *replay.Result
		if unauthErr == nil {
			unauthPtr = &unauthRes
		}
		unauthBody, unauthFailed := controlLegOutcome(unauthPtr, unauthErr, false)
		decision = confirmTwiceBound(
			judge(first, negBody, unauthBody, negFailed, unauthFailed),
			judge(second, negBody, unauthBody, negFailed, unauthFailed),
			first.Exchange, second.Exchange)
		if decision.Reportable {
			fresh, err := engine.ReplayFresh(context.Background(), read, as)
			if err != nil {
				decision = oracle.ClassifyCache(decision, oracle.Decision{
					Verdict: oracle.Inconclusive, Rule: oracle.RuleTransportError,
					OwnerLabel: ownerLabel, AccessedAs: as.Label,
					Reason: "cache-busted fresh leg could not run",
				})
			} else {
				decision = oracle.ClassifyCache(decision,
					judge(fresh, negBody, unauthBody, negFailed, unauthFailed))
			}
		}
	}
	// QUERY empirical gate (2026-12-21): the body gate
	// cannot prove this server treats QUERY as safe, so
	// re-read as owner and compare canonical hash with
	// the baseline. A changed owner state means the
	// "read" mutated — downgrade, never reportable.
	if row.Method == "QUERY" {
		after, err := engine.Replay(context.Background(),
			jsonExchange("owner-baseline", "GET", check.ReadURL, ""), owner)
		if err != nil || after.Exchange.Status < 200 || after.Exchange.Status >= 300 ||
			oracle.CanonicalHash(after.Exchange.ResponseBody) != ownerBaselineHash {
			row.Verdict = string(oracle.Inconclusive)
			row.Class = ""
			row.Reportable = false
			row.Candidate = false
			row.CleanupVerified = false
			row.Detail = "QUERY read leg changed owner state or owner GET re-read unavailable (canonical hash vs pre-QUERY GET baseline); downgraded to INCONCLUSIVE, cleanup not verified"
			row.DurationMillis = time.Since(start).Milliseconds()
			return row
		}
	}
	row.Verdict = string(decision.Verdict)
	row.Class = honestClass(decision.Verdict, decision.Class)
	row.Rule = decision.Rule
	row.Reportable = decision.Reportable
	row.Candidate = decision.Verdict == oracle.Confirmed && !decision.Reportable
	row.CleanupVerified = true
	row.Detail = decision.Reason + " | cleanup: read-only check, nothing to clean"
	row.DurationMillis = time.Since(start).Milliseconds()
	return row
}

// runMatrixFunctionCheck is the vertical half of the
// matrix: one privileged request delegated to the bfla
// probe (admin baseline, low-privilege replay,
// unauthenticated + reflection controls, second clean
// run), reported as one matrix row. Proof comes from
// expect_contains/expect_absent when declared, from
// {{marker}} templating with verify_url, or otherwise
// from the marker file (the canary only the admin
// baseline serves) — the same shapes verify-action
// accepts, judged by the same deterministic rules.
func runMatrixFunctionCheck(engine *replay.Engine, owner, as models.Identity, check matrixCheck, defaultMarkerFile string, byLabel map[string]models.Identity, row matrixRow, start time.Time) matrixRow {
	method := strings.ToUpper(strings.TrimSpace(check.Method))
	if method == "" {
		method = "GET"
	}
	row.Method = method
	if row.Name == "" {
		row.Name = method + " " + models.RedactURL(maskMatrixProof(check.URL, check.ExpectContains, check.ExpectAbsent))
	}
	admin, low, err := resolveFunctionIdentities(check, owner, as, byLabel)
	if err != nil {
		// Pre-checked before traffic in cmdAuthzMatrix;
		// kept as a row-level refusal for direct callers.
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: " + err.Error()
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	templated := strings.Contains(check.URL, "{{marker}}") ||
		strings.Contains(check.Body, "{{marker}}") ||
		strings.Contains(check.VerifyURL, "{{marker}}") ||
		strings.Contains(check.RestoreURL, "{{marker}}") ||
		strings.Contains(check.RestoreBody, "{{marker}}")
	marker := ""
	if check.ExpectContains == "" && check.ExpectAbsent == "" && !templated {
		markerFile := check.MarkerFile
		if markerFile == "" {
			markerFile = defaultMarkerFile
		}
		m, err := canaryfile.Read(markerFile)
		if err != nil {
			row.Verdict = string(oracle.Inconclusive)
			row.Detail = "marker file unreadable or invalid: " + errNoEcho(err, markerFile) +
				" (or declare expect_contains/expect_absent for this function check)"
			row.DurationMillis = time.Since(start).Milliseconds()
			return row
		}
		marker = m
	}
	var restore *models.Exchange
	if check.RestoreURL != "" {
		restoreMethod := strings.ToUpper(strings.TrimSpace(check.RestoreMethod))
		if restoreMethod == "" {
			restoreMethod = "PUT"
		}
		r := jsonExchange(admin.Label, restoreMethod, check.RestoreURL, check.RestoreBody)
		restore = &r
	}
	res, err := bfla.Run(context.Background(), bfla.Input{
		Engine: engine, Admin: admin, Low: low,
		Request:        jsonExchange(admin.Label, method, check.URL, check.Body),
		Marker:         marker,
		ExpectContains: check.ExpectContains,
		ExpectAbsent:   check.ExpectAbsent,
		VerifyURL:      check.VerifyURL,
		Restore:        restore,
	})
	row.DurationMillis = time.Since(start).Milliseconds()
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: " + err.Error()
		return row
	}
	d := res.Decision
	row.Verdict = string(d.Verdict)
	row.Class = honestClass(d.Verdict, d.Class)
	row.Rule = d.Rule
	row.Reportable = d.Reportable
	row.Candidate = d.Verdict == oracle.Confirmed && !d.Reportable
	row.CleanupVerified = res.CleanupVerified
	row.Detail = fmt.Sprintf("admin: %s  low-privilege: %s | %s", admin.Label, low.Label, d.Reason)
	if res.CleanupApplicable {
		row.Detail += " | cleanup: " + res.CleanupDetail
	}
	return row
}

// maskMatrixProof masks declared proof values in a URL
// before it becomes a row name (printed + JSON).
func maskMatrixProof(s string, values ...string) string {
	s = replay.MaskCanaries(s)
	for _, v := range values {
		if v != "" {
			sum := sha256.Sum256([]byte(v))
			s = strings.ReplaceAll(s, v, "proof-sha256:"+hex.EncodeToString(sum[:]))
		}
	}
	return s
}

// matrixReadMethod defaults the snapshot/read leg to GET;
// POST is for a GraphQL query envelope in read_body
// (stateverify/oracle gates refuse mutation documents
// on snapshot legs; read checks judge by canary only).
func matrixReadMethod(check matrixCheck) string {
	m := strings.ToUpper(strings.TrimSpace(check.ReadMethod))
	if m == "" {
		return "GET"
	}
	return m
}

// writeFileAtomic0600 writes via a same-directory temp
// file + rename at 0600: the finding store is client
// data at rest, and a crash mid-write must not tear it.
func writeFileAtomic0600(path string, raw []byte) error {
	return writeFileAtomicPerm(path, raw, 0o600)
}

// readURLCarrierRefusal refuses read-check URLs carrying
// a write through the URL itself: destructive/state
// action last segment, or _method/GraphQL carrier
// query parameters (any separator, case-insensitive).
func readURLCarrierRefusal(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "read_url unparseable"
	}
	segs := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	if len(segs) > 0 {
		last := strings.ToLower(segs[len(segs)-1])
		for _, w := range strings.FieldsFunc(last, func(r rune) bool {
			return r == '-' || r == '_'
		}) {
			switch w {
			case "delete", "remove", "destroy", "wipe", "purge",
				"transfer", "grant", "revoke", "reset",
				"share", "archive", "publish", "duplicate",
				"clone", "star", "pin":
				return "read check targets a state-changing action segment (" + w + "); use write/function kind with restore"
			}
		}
	}
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, _, _ := strings.Cut(pair, "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			return "read_url query parameter undecodable"
		}
		switch strings.ToLower(strings.TrimSpace(decoded)) {
		case "_method", "query", "operationname", "extensions",
			"persistedquery", "doc_id", "documentid", "action":
			return "read_url carries a write/GraphQL carrier parameter (" + decoded + ")"
		}
	}
	return ""
}

// runMatrixMarkerlessCheck is the markerless-delete
// matrix kind: composite object token + surviving
// control token in the owner view, DELETE only, second
// fresh object for reportable (same contract as
// verify-write markerless mode).
func runMatrixMarkerlessCheck(engine *replay.Engine, owner, as models.Identity, ownerLabel string, check matrixCheck, row matrixRow, start time.Time) matrixRow {
	row.Method = "DELETE"
	if row.Name == "" {
		row.Name = "DELETE " + models.RedactURL(check.WriteURL)
	}
	run := func(writeURL, objectToken string) (stateverify.MarkerlessResult, error) {
		return stateverify.RunMarkerlessDelete(context.Background(), stateverify.MarkerlessInput{
			Engine: engine, Owner: owner, As: as,
			Read:         jsonExchange(ownerLabel, "GET", check.ReadURL, ""),
			WriteURL:     writeURL,
			ObjectToken:  objectToken,
			ControlToken: check.ControlToken,
		})
	}
	first, err := run(check.WriteURL, check.ObjectToken)
	row.DurationMillis = time.Since(start).Milliseconds()
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "refused: " + err.Error()
		return row
	}
	row.Verdict = string(first.Decision.Verdict)
	row.Class = honestClass(first.Decision.Verdict, first.Decision.Class)
	row.Rule = first.Decision.Rule
	row.CleanupVerified = first.CleanupVerified
	row.Detail = first.Decision.Reason
	if first.Decision.Verdict != oracle.Confirmed {
		return row
	}
	if check.SecondWriteURL == "" || check.SecondObjectToken == "" {
		row.Candidate = true
		row.Detail += " | candidate only: supply second_write_url/second_object_token with a fresh owned object"
		return row
	}
	second, err := run(check.SecondWriteURL, check.SecondObjectToken)
	row.DurationMillis = time.Since(start).Milliseconds()
	if err != nil {
		row.Candidate = true
		row.Detail += " | second clean run refused: " + err.Error()
		return row
	}
	combined := oracle.CombineMarkerless(first.Decision, second.Decision)
	row.Verdict = string(combined.Verdict)
	row.Class = honestClass(combined.Verdict, combined.Class)
	row.Rule = combined.Rule
	row.Reportable = combined.Reportable && first.CleanupVerified && second.CleanupVerified
	row.Candidate = combined.Verdict == oracle.Confirmed && !row.Reportable
	row.CleanupVerified = first.CleanupVerified && second.CleanupVerified
	row.Detail = combined.Reason
	return row
}

// matrixCheckPath is the URL path a check exercises, for
// perm-coverage tuple matching. Function checks carry
// their own URL; read/write/markerless checks exercise
// the write URL (the cross-identity attempt), falling
// back to the read URL.
func matrixCheckPath(check matrixCheck, kind string) string {
	raw := check.WriteURL
	if kind == "function" {
		raw = check.URL
	}
	if raw == "" {
		raw = check.ReadURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return ""
	}
	return u.Path
}
