package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canaryfile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/findingstore"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/planlint"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// authz-matrix runs a plan of write/delete state-
// verification checks against one canary object (or
// several, via per-check marker files) and prints the
// authorization matrix a client report needs: every
// method, every verdict, cleanup state, and time.
// Research steering (2026-12-15): the common partial
// fix is a patched read handler with forgotten write/
// delete handlers — the matrix makes that gap visible
// in one table instead of one command per method.

type matrixCheck struct {
	Name          string `json:"name"`
	Kind          string `json:"kind,omitempty"` // "write" (default) or "read"
	ReadURL       string `json:"read_url"`
	WriteMethod   string `json:"write_method"`
	WriteURL      string `json:"write_url"`
	WriteBody     string `json:"write_body,omitempty"`
	RestoreMethod string `json:"restore_method,omitempty"`
	RestoreURL    string `json:"restore_url,omitempty"`
	RestoreBody   string `json:"restore_body,omitempty"`
	MarkerFile    string `json:"marker_file,omitempty"` // overrides --marker-file
}

type matrixPlan struct {
	Checks []matrixCheck `json:"checks"`
}

type matrixRow struct {
	Name            string `json:"name"`
	Method          string `json:"method"`
	Verdict         string `json:"verdict"`
	Class           string `json:"class,omitempty"`
	Reportable      bool   `json:"reportable"`
	Candidate       bool   `json:"candidate,omitempty"`
	CleanupVerified bool   `json:"cleanup_verified"`
	Detail          string `json:"detail"`
	DurationMillis  int64  `json:"duration_ms"`
}

func cmdAuthzMatrix(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r authz-matrix --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] --marker-file <path> --plan <plan.json> [--json-out <file>]"
	fs, ok := parseFlags(argv,
		[]string{"--identities", "--owner", "--as", "--allow", "--marker-file", "--plan", "--json-out", "--workers", "--md-out", "--store"},
		[]string{"--allow-writes"}, usage, stderr)
	if !ok {
		return 2
	}
	if !fs.require("--identities", "--owner", "--as", "--marker-file", "--plan") {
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
		fmt.Fprintf(stderr, "ERROR: read plan: %v\n", err)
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
	owner, ok := loadIdentity(fs.values["--identities"], ownerLabel, stderr)
	if !ok {
		return 2
	}
	as, ok := loadIdentity(fs.values["--identities"], asLabel, stderr)
	if !ok {
		return 2
	}
	engine := fs.engine(true)

	fmt.Fprintln(stdout, "Authorization matrix — write/delete state verification (owner read-back proof)")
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
			rows[i] = runMatrixCheck(engine, *owner, *as, ownerLabel, check, fs.values["--marker-file"])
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
				rows[i] = runMatrixCheck(engine, *owner, *as, ownerLabel, check, fs.values["--marker-file"])
			}(i, check)
		}
		wg.Wait()
	}
	reportable, candidates, inconclusive := 0, 0, 0
	for _, row := range rows {
		switch {
		case row.Reportable:
			reportable++
		case row.Candidate:
			candidates++
		case row.Verdict == string(oracle.Inconclusive):
			inconclusive++
		}
		fmt.Fprintf(stdout, "  %s | %s | %s | %s | %v | %v | %d\n",
			row.Name, row.Method, row.Verdict, classOrDash(row.Class),
			row.Reportable, row.CleanupVerified, row.DurationMillis)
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
		if err := os.WriteFile(out, []byte(md), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write md-out: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "  matrix report written to %s\n", out)
	}
	if out := fs.values["--json-out"]; out != "" {
		raw, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		if err := os.WriteFile(out, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write json-out: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "  matrix JSON written to %s\n", out)
	}
	if storePath := fs.values["--store"]; storePath != "" {
		store := &findingstore.Store{}
		if raw, err := os.ReadFile(storePath); err == nil {
			if err := store.Load(raw); err != nil {
				fmt.Fprintf(stderr, "ERROR: finding store %s: %v\n", storePath, err)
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
		if err := os.WriteFile(storePath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write store: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "  finding store: %d new, %d total in %s\n", newFindings, store.Len(), storePath)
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

func classOrDash(c string) string {
	if c == "" {
		return "-"
	}
	return c
}

func runMatrixCheck(engine *replay.Engine, owner, as models.Identity, ownerLabel string, check matrixCheck, defaultMarkerFile string) matrixRow {
	start := time.Now()
	row := matrixRow{Name: check.Name, Method: strings.ToUpper(check.WriteMethod)}
	if row.Name == "" {
		row.Name = row.Method + " " + check.WriteURL
	}
	markerFile := check.MarkerFile
	if markerFile == "" {
		markerFile = defaultMarkerFile
	}
	marker, err := canaryfile.Read(markerFile)
	if err != nil {
		row.Verdict = string(oracle.Inconclusive)
		row.Detail = "marker file unreadable or invalid: " + err.Error()
		row.DurationMillis = time.Since(start).Milliseconds()
		return row
	}
	if strings.EqualFold(check.Kind, "read") {
		return runMatrixReadCheck(engine, owner, as, ownerLabel, check, marker, row, start)
	}
	read := jsonExchange(ownerLabel, "GET", check.ReadURL, "")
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
	row.Class = string(res.Decision.Class)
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
	decision := oracle.ConfirmTwice(res.Decision, second.Decision)
	row.Reportable = decision.Reportable
	row.Candidate = !decision.Reportable
	row.CleanupVerified = second.CleanupVerified
	if decision.Reportable {
		row.Detail = decision.Reason + " | cleanup: " + second.CleanupDetail
	}
	return row
}

// runMatrixReadCheck is the read half of the matrix:
// the owner's canary read replayed as the other
// identity twice, judged by the read oracle with the
// reflection/public/cache controls. One matrix then
// shows read and write enforcement side by side.
func runMatrixReadCheck(engine *replay.Engine, owner, as models.Identity, ownerLabel string, check matrixCheck, marker string, row matrixRow, start time.Time) matrixRow {
	row.Method = "GET"
	registry := canary.NewRegistry()
	_ = registry.Register(canary.Canary{Marker: marker, OwnerLabel: ownerLabel, SourceEndpoint: check.ReadURL})
	read := jsonExchange(ownerLabel, "GET", check.ReadURL, "")
	judge := func(res replay.Result, neg, unauth string) oracle.Decision {
		return oracle.Judge(oracle.Input{
			OwnerLabel: ownerLabel, AccessedAs: as.Label,
			Replay: res, Registry: registry,
			NegativeControlBody: neg, UnauthenticatedBody: unauth,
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
	decision := oracle.ConfirmTwice(judge(first, "", ""), judge(second, "", ""))
	if decision.Reportable {
		negBody, unauthBody := "", ""
		if u, err := parseControlURL(check.ReadURL, marker); err == nil {
			junk := jsonExchange(ownerLabel, "GET", u, "")
			if res, err := engine.Replay(context.Background(), junk, as); err == nil {
				negBody = res.Exchange.ResponseBody
			}
		}
		anon := models.Identity{Label: "unauthenticated"}
		if res, err := engine.Replay(context.Background(), read, anon); err == nil {
			unauthBody = res.Exchange.ResponseBody
		}
		decision = oracle.ConfirmTwice(judge(first, negBody, unauthBody), judge(second, negBody, unauthBody))
		if decision.Reportable {
			if fresh, err := engine.ReplayFresh(context.Background(), read, as); err == nil {
				decision = oracle.ClassifyCache(decision, judge(fresh, negBody, unauthBody))
			}
		}
	}
	row.Verdict = string(decision.Verdict)
	row.Class = string(decision.Class)
	row.Reportable = decision.Reportable
	row.Candidate = decision.Verdict == oracle.Confirmed && !decision.Reportable
	row.CleanupVerified = true
	row.Detail = decision.Reason + " | cleanup: read-only check, nothing to clean"
	row.DurationMillis = time.Since(start).Milliseconds()
	return row
}
