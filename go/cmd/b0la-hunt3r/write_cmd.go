package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canaryfile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// This file wires the write/delete half of Week 3 into
// the CLI (2026-12-15):
//
//   - plant-canary: the owner creates a canary object on
//     an authorised lab target, read-back verifies the
//     marker, and the marker is stored 0600 (only its
//     hash is ever printed).
//   - verify-write: state verification of a cross-
//     identity write/delete against that canary object.
//
// Safety contract (same as the libraries): scope
// allowlist (localhost default), explicit --allow-writes
// opt-in for any state-changing traffic, canary objects
// only as write targets, second clean run before a
// finding is reportable, cleanup verified loudly.

type flagSet struct {
	values  map[string]string
	bools   map[string]bool
	allow   []string
	headers []string // repeatable --header values (verify-action)
	usage   string
	stderr  io.Writer
}

// parseFlags parses --name value, --name=value and
// --bool flags. Unknown flags and positionals are usage
// errors, as are duplicate flags (except the repeatable
// --allow and --header), a glued value on a bool flag,
// and an empty or (spaced) flag-like value: a missing
// value never silently swallows the next flag. A glued
// value may itself start with "--" (e.g. --body=--x),
// since the "=" form is unambiguous and bodies and
// expectations are free-form (wave 12).
func parseFlags(argv []string, valueFlags, boolFlags []string, usage string, stderr io.Writer) (*flagSet, bool) {
	fs := &flagSet{values: map[string]string{}, bools: map[string]bool{}, usage: usage, stderr: stderr}
	valueOK := map[string]bool{}
	for _, f := range valueFlags {
		valueOK[f] = true
	}
	boolOK := map[string]bool{}
	for _, f := range boolFlags {
		boolOK[f] = true
	}
	seen := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		name, value, glued := strings.Cut(argv[i], "=")
		switch {
		case boolOK[name] && !glued:
			if seen[name] {
				fmt.Fprintln(stderr, usage)
				return nil, false
			}
			seen[name] = true
			fs.bools[name] = true
		case valueOK[name]:
			if seen[name] && name != "--allow" && name != "--header" {
				fmt.Fprintln(stderr, usage)
				return nil, false
			}
			seen[name] = true
			if !glued {
				if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, usage)
					return nil, false
				}
				i++
				value = argv[i]
			}
			if value == "" {
				fmt.Fprintln(stderr, usage)
				return nil, false
			}
			if name == "--allow" {
				fs.allow = append(fs.allow, strings.Split(value, ",")...)
			} else if name == "--header" {
				fs.headers = append(fs.headers, value)
			} else {
				fs.values[name] = value
			}
		default:
			fmt.Fprintln(stderr, usage)
			return nil, false
		}
	}
	return fs, true
}

func (fs *flagSet) require(names ...string) bool {
	for _, n := range names {
		if fs.values[n] == "" {
			fmt.Fprintln(fs.stderr, fs.usage)
			return false
		}
	}
	return true
}

func (fs *flagSet) engine(allowWrites bool) *replay.Engine {
	sc := scope.DefaultScope()
	for _, h := range fs.allow {
		sc.AllowedHosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return replay.NewEngine(replay.Options{Scope: sc, AllowStateChanging: allowWrites})
}

func loadIdentity(path, label string, stderr io.Writer) (*models.Identity, bool) {
	ids, err := identities.LoadIdentities(path)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, path))
		return nil, false
	}
	for i := range ids {
		if ids[i].Label == label {
			return &ids[i], true
		}
	}
	fmt.Fprintf(stderr, "ERROR: identity %q not in the identities file\n", label)
	return nil, false
}

func jsonExchange(label, method, url, body string) models.Exchange {
	ex := models.Exchange{IdentityLabel: label, Method: method, URL: url, RequestBody: body}
	if body != "" {
		ex.RequestHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: "application/json"},
		}
	}
	return ex
}

// cmdPlantCanary creates the owner's canary object.
// The create body (and optionally the create URL) must
// contain {{marker}}; the read URL may contain {{id}},
// filled from the create response's JSON "id" field.
// The marker file is written only after the owner
// read-back proves the marker is stored.
func cmdPlantCanary(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r plant-canary --identities <f> --owner <label> --allow-writes [--allow <host,host>] --create-method <POST|PUT> --create-url <url> --create-body <json with {{marker}}> --read-url <url, may contain {{id}}> --marker-file <path> [--out-export <export.json>] [--force]"
	fs, ok := parseFlags(argv,
		[]string{"--identities", "--owner", "--allow", "--create-method", "--create-url", "--create-body", "--read-url", "--marker-file", "--out-export"},
		[]string{"--allow-writes", "--force"}, usage, stderr)
	if !ok {
		return 2
	}
	if !fs.require("--identities", "--owner", "--create-url", "--create-body", "--read-url", "--marker-file") {
		return 2
	}
	if !fs.bools["--allow-writes"] {
		fmt.Fprintln(stderr, "ERROR: planting creates an object; pass --allow-writes to opt in explicitly")
		return 2
	}
	method := strings.ToUpper(fs.values["--create-method"])
	if method == "" {
		method = "POST"
	}
	if method != "POST" && method != "PUT" {
		fmt.Fprintln(stderr, "ERROR: --create-method must be POST or PUT")
		return 2
	}
	if !strings.Contains(fs.values["--create-body"], "{{marker}}") &&
		!strings.Contains(fs.values["--create-url"], "{{marker}}") {
		fmt.Fprintln(stderr, "ERROR: create body or URL must contain {{marker}} so the canary is planted")
		return 2
	}
	if _, err := os.Stat(fs.values["--marker-file"]); err == nil && !fs.bools["--force"] {
		fmt.Fprintln(stderr, "ERROR: marker file exists; refusing to overwrite (use --force)")
		return 2
	}
	owner, ok := loadIdentity(fs.values["--identities"], fs.values["--owner"], stderr)
	if !ok {
		return 2
	}
	marker, err := canary.Mint()
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: mint canary: %v\n", err)
		return 1
	}
	engine := fs.engine(true)
	createURL := strings.ReplaceAll(fs.values["--create-url"], "{{marker}}", marker)
	createBody := strings.ReplaceAll(fs.values["--create-body"], "{{marker}}", marker)
	// Recorded label differs from the owner so the
	// engine's same-identity guard does not fire; the
	// auth presented is the owner's.
	created, err := engine.Replay(context.Background(),
		jsonExchange("plant-canary", method, createURL, createBody), *owner)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: create refused: %v\n", err)
		return 2
	}
	if created.TransportErr != "" || created.Exchange.Status < 200 || created.Exchange.Status >= 300 {
		fmt.Fprintf(stderr, "ERROR: canary create failed (status %d, err %q); nothing planted\n",
			created.Exchange.Status, created.TransportErr)
		return 1
	}
	readURL := fs.values["--read-url"]
	objectID := extractObjectID(created.Exchange.ResponseBody)
	if strings.Contains(readURL, "{{id}}") {
		if objectID == "" {
			fmt.Fprintln(stderr, "ERROR: create response has no JSON id field for {{id}}; object may exist — clean up manually, marker NOT saved")
			return 3
		}
		readURL = strings.ReplaceAll(readURL, "{{id}}", url.PathEscape(objectID))
	}
	readBack, err := engine.Replay(context.Background(),
		jsonExchange("plant-canary", "GET", readURL, ""), *owner)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: read-back refused: %v; object may exist — clean up manually, marker NOT saved\n", err)
		return 3
	}
	if !strings.Contains(readBack.Exchange.ResponseBody, marker) {
		fmt.Fprintf(stderr, "ERROR: read-back (status %d) does not contain the canary marker; planting NOT verified, marker NOT saved — clean up manually\n",
			readBack.Exchange.Status)
		return 3
	}
	if err := canaryfile.Write(fs.values["--marker-file"], marker, fs.bools["--force"]); err != nil {
		fmt.Fprintf(stderr, "ERROR: write marker file: %s\n", errNoEcho(err, fs.values["--marker-file"]))
		return 1
	}
	fmt.Fprintln(stdout, "Canary planted and verified by owner read-back")
	fmt.Fprintf(stdout, "  owner: %s  create: %s %s -> %d  read-back: GET %s -> %d\n",
		owner.Label, method, models.RedactURL(replay.MaskCanaries(createURL)), created.Exchange.Status,
		models.RedactURL(readURL), readBack.Exchange.Status)
	if objectID != "" {
		fmt.Fprintf(stdout, "  object id: %s\n", objectID)
	}
	fmt.Fprintf(stdout, "  marker sha256: %s (raw marker in the marker file, mode 0600)\n",
		canary.Hash(marker))
	if exportPath := fs.values["--out-export"]; exportPath != "" {
		// Owner read-back as a recorder export, ready
		// for the replay command's read-side proof.
		ex := readBack.Exchange
		ex.IdentityLabel = owner.Label
		ex.Method = "GET"
		ex.URL = readURL
		ex.RequestBody = ""
		if err := refuseSymlinkTarget(exportPath); err != nil {
			fmt.Fprintf(stderr, "ERROR: write export: %s\n", errNoEcho(err, exportPath))
			return 1
		}
		if err := recorder.DumpExchanges([]models.Exchange{ex}, exportPath); err != nil {
			fmt.Fprintf(stderr, "ERROR: write export: %s\n", errNoEcho(err, exportPath))
			return 1
		}
		fmt.Fprintf(stdout, "  owner export written (feed it to: replay --owner %s --as <label>)\n",
			owner.Label)
	}
	return 0
}

// extractObjectID finds the created object's ID in a
// create response. Real APIs wrap the object — Juice
// Shop answers {"status":"success","data":{...,"id":N}}
// (found live 2026-12-16: top-level-only extraction made
// plant-canary fail on a real lab). Search order is
// deterministic: the top level first, then known wrapper
// keys, then any other nested object (sorted keys), to a
// bounded depth. A bare JSON array's first object is
// also accepted. Only id/_id/uuid count — a nested
// foreign key (userId, basketId) is never the object.
func extractObjectID(body string) string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return ""
	}
	return findObjectID(v, 0)
}

func findObjectID(v any, depth int) string {
	if depth > 3 {
		return ""
	}
	switch t := v.(type) {
	case []any:
		if len(t) > 0 {
			return findObjectID(t[0], depth+1)
		}
	case map[string]any:
		for _, key := range []string{"id", "_id", "uuid"} {
			switch id := t[key].(type) {
			case string:
				if strings.TrimSpace(id) != "" {
					return strings.TrimSpace(id)
				}
			case float64:
				// %v would render 1000000 as 1e+06.
				return strconv.FormatFloat(id, 'f', -1, 64)
			}
		}
		for _, key := range []string{"data", "result", "object", "item", "payload", "record"} {
			if nested, ok := t[key]; ok {
				if id := findObjectID(nested, depth+1); id != "" {
					return id
				}
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if id := findObjectID(t[k], depth+1); id != "" {
				return id
			}
		}
	}
	return ""
}

// cmdVerifyWrite runs state verification of one
// cross-identity write/delete against the owner's
// canary object. Exit codes: 0 not confirmed, 1
// reportable finding (confirmed twice), 2 usage or
// safety refusal, 3 confirmed once but not reportable
// (no second clean run possible, or cleanup failed).
func cmdVerifyWrite(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r verify-write --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] --marker-file <path> --read-url <url> [--read-method <GET|POST|QUERY>] [--read-body <graphql query or QUERY filter json>] --write-method <PUT|PATCH|DELETE|POST> --write-url <url> [--write-body <json>] [--restore-method <PUT|POST|PATCH>] [--restore-url <url>] [--restore-body <json, may contain {{marker}}>] [--out-dir <dir>] [--post-reads <1-5>] [--settle-ms <0-10000>] | markerless delete: --object-token <composite-json-fragment> --control-token <fragment> [--second-write-url <url> --second-object-token <fragment>] (no --marker-file)"
	fs, ok := parseFlags(argv,
		[]string{"--identities", "--owner", "--as", "--allow", "--marker-file", "--read-url",
			"--write-method", "--write-url", "--write-body",
			"--restore-method", "--restore-url", "--restore-body", "--out-dir", "--json-out", "--post-reads", "--settle-ms", "--read-method", "--read-body", "--object-token", "--control-token", "--second-write-url", "--second-object-token"},
		[]string{"--allow-writes"}, usage, stderr)
	if !ok {
		return 2
	}
	markerless := fs.values["--object-token"] != "" || fs.values["--control-token"] != ""
	if markerless {
		if !fs.require("--identities", "--owner", "--as", "--read-url", "--write-url", "--object-token", "--control-token") {
			return 2
		}
	} else if !fs.require("--identities", "--owner", "--as", "--marker-file", "--read-url", "--write-method", "--write-url") {
		return 2
	}
	if !fs.bools["--allow-writes"] {
		fmt.Fprintln(stderr, "ERROR: write verification sends state-changing traffic; pass --allow-writes to opt in explicitly")
		return 2
	}
	ownerLabel, asLabel := fs.values["--owner"], fs.values["--as"]
	if ownerLabel == asLabel {
		fmt.Fprintln(stderr, "ERROR: --owner and --as must differ")
		return 2
	}
	if markerless {
		return cmdVerifyWriteMarkerless(fs, stdout, stderr)
	}
	marker, err := canaryfile.Read(fs.values["--marker-file"])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: read marker file: %s\n", errNoEcho(err, fs.values["--marker-file"]))
		return 2
	}
	if okPerm, detail := canaryfile.CheckPermissions(fs.values["--marker-file"]); !okPerm {
		fmt.Fprintf(stderr, "WARNING: marker file permissions: %s\n", detail)
	}
	owner, ok := loadIdentity(fs.values["--identities"], ownerLabel, stderr)
	if !ok {
		return 2
	}
	as, ok := loadIdentity(fs.values["--identities"], asLabel, stderr)
	if !ok {
		return 2
	}
	writeMethod := strings.ToUpper(fs.values["--write-method"])
	// Snapshot read leg: GET by default; POST only for a
	// GraphQL query body (stateverify refuses mutation /
	// subscription / batch documents before traffic).
	readMethod := strings.ToUpper(fs.values["--read-method"])
	if readMethod == "" {
		readMethod = "GET"
	}
	if readMethod != "GET" && readMethod != "POST" && readMethod != "QUERY" {
		fmt.Fprintln(stderr, "ERROR: --read-method must be GET, POST (GraphQL query) or QUERY")
		return 2
	}
	read := jsonExchange(ownerLabel, readMethod, fs.values["--read-url"], fs.values["--read-body"])
	write := jsonExchange(ownerLabel, writeMethod, fs.values["--write-url"], fs.values["--write-body"])
	var restore *models.Exchange
	if fs.values["--restore-url"] != "" {
		restoreMethod := strings.ToUpper(fs.values["--restore-method"])
		if restoreMethod == "" {
			restoreMethod = "PUT"
		}
		r := jsonExchange(ownerLabel, restoreMethod, fs.values["--restore-url"],
			strings.ReplaceAll(fs.values["--restore-body"], "{{marker}}", marker))
		restore = &r
	}
	postReads, settleMS := 1, 0
	if v := fs.values["--post-reads"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 5 {
			fmt.Fprintln(stderr, "ERROR: --post-reads must be 1-5")
			return 2
		}
		postReads = n
	}
	if v := fs.values["--settle-ms"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			fmt.Fprintln(stderr, "ERROR: --settle-ms must be 0-10000")
			return 2
		}
		settleMS = n
	}
	engine := fs.engine(true)
	run := func() (stateverify.Result, error) {
		return stateverify.Run(context.Background(), stateverify.Input{
			Engine: engine, Owner: *owner, As: *as, Marker: marker,
			Read: read, Write: write, Restore: restore,
			PostReads: postReads, SettleDelay: time.Duration(settleMS) * time.Millisecond,
		})
	}

	start := time.Now()
	defer func() {
		fmt.Fprintf(stdout, "  elapsed: %d ms\n", time.Since(start).Milliseconds())
	}()
	fmt.Fprintln(stdout, "Write/delete BOLA state verification — owner read-back is the proof, status codes are not")
	fmt.Fprintf(stdout, "  owner: %s  accessed-as: %s  write: %s %s  marker sha256: %s\n",
		ownerLabel, asLabel, writeMethod, models.RedactURL(fs.values["--write-url"]), canary.Hash(marker))

	writeJSON := func(verdict oracle.Verdict, class oracle.Class, reportable, candidate, cleanup bool, detail string) {
		out := fs.values["--json-out"]
		if out == "" {
			return
		}
		classStr := honestClass(verdict, class) // only CONFIRMED earns a class, JSON included
		row := matrixRow{
			Name: writeMethod + " " + models.RedactURL(fs.values["--write-url"]), Method: writeMethod,
			Verdict: string(verdict), Class: classStr, Reportable: reportable,
			Candidate: candidate, CleanupVerified: cleanup, Detail: detail,
			DurationMillis: time.Since(start).Milliseconds(),
		}
		raw, err := json.MarshalIndent(row, "", "  ")
		if err == nil {
			_ = writeFileAtomicPerm(out, append(raw, '\n'), 0o644)
		}
	}
	first, err := run()
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	printWriteResult(stdout, "run 1", first)
	if first.Decision.Verdict != oracle.Confirmed {
		writeJSON(first.Decision.Verdict, first.Decision.Class, false, false,
			first.CleanupVerified, first.Decision.Reason)
		if first.Decision.Verdict == oracle.Inconclusive {
			return 3
		}
		return 0
	}
	// Confirmed once is a candidate, never a finding.
	// A second clean run needs the canary object back:
	// only possible when restore put it back and cleanup
	// verified. A delete without restore must be
	// re-planted by the operator and re-run.
	if restore == nil || !first.CleanupVerified {
		fmt.Fprintln(stdout, "  CANDIDATE only: confirmed once, but no second clean run is possible")
		if restore == nil {
			fmt.Fprintln(stdout, "  (no --restore supplied: re-plant the canary with plant-canary and re-run to reproduce)")
		} else {
			fmt.Fprintln(stdout, "  (cleanup was not verified; fix cleanup before any second run)")
		}
		writeJSON(first.Decision.Verdict, first.Decision.Class, false, true,
			first.CleanupVerified, first.Decision.Reason+" | candidate only")
		return 3
	}
	second, err := run()
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: second clean run refused: %v\n", err)
		return 3
	}
	printWriteResult(stdout, "run 2", second)
	decision := confirmTwiceBound(first.Decision, second.Decision, first.Write.Exchange, second.Write.Exchange)
	if !decision.Reportable {
		fmt.Fprintf(stdout, "  NOT REPORTABLE: %s — %s\n", decision.Verdict, decision.Reason)
		// Write JSON here too: a stale --json-out from
		// an earlier run must not look current.
		writeJSON(decision.Verdict, decision.Class, false,
			decision.Verdict == oracle.Confirmed, second.CleanupVerified,
			decision.Reason+" | not reportable")
		return 3
	}
	fmt.Fprintf(stdout, "  REPORTABLE FINDING: %s (%s) — %s\n", decision.Class, decision.Rule, decision.Reason)
	if outDir := fs.values["--out-dir"]; outDir != "" {
		pack, err := evidence.Build(evidence.Input{
			Decision: decision, Baseline: first.PreRead.Exchange,
			First: first.Write, Second: second.Write, WritesUsed: true,
			Write: &evidence.WriteEvidence{
				Method: writeMethod, PreStateHash: second.Pre.ContentHash,
				PostStateHash: second.Post.ContentHash, PreStatus: second.Pre.Status,
				PostStatus: second.Post.Status, CleanupVerified: second.CleanupVerified,
				CleanupDetail: second.CleanupDetail,
			},
		})
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: evidence pack: %v\n", err)
			return 1
		}
		if err := writeEvidencePack(outDir, pack); err != nil {
			fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, outDir))
			return 1
		}
		fmt.Fprintln(stdout, "    evidence pack written")
	}
	if !second.CleanupVerified {
		fmt.Fprintln(stdout, "  WARNING: cleanup after run 2 was not verified — see run 2 detail above")
	}
	writeJSON(decision.Verdict, decision.Class, true, false,
		second.CleanupVerified, decision.Reason)
	return 1
}

func printWriteResult(stdout io.Writer, label string, res stateverify.Result) {
	// Only CONFIRMED earns a finding class in print: a
	// defended DELETE carrying object_delete beside
	// NOT_CONFIRMED reads like a finding (same rule as
	// gql-live output, applied here 2026-12-20 after the
	// live Juice delete printed that shape).
	fmt.Fprintf(stdout, "  %s: %s (%s) — %s\n", label, res.Decision.Verdict, gqlClassOrDash(res.Decision), res.Decision.Reason)
	fmt.Fprintf(stdout, "  %s cleanup verified: %v — %s\n", label, res.CleanupVerified, res.CleanupDetail)
}

// parseControlURL builds the negative-control URL: a
// junk path carrying the marker as a query value. If
// the server echoes it, the marker in a replayed
// response may be reflection, not a leak.
func parseControlURL(rawURL, marker string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host + "/b0la-negative-control?test=" + url.QueryEscape(marker), nil
}

// cmdVerifyWriteMarkerless is the markerless-delete
// branch of verify-write (2026-12-21): composite object
// token + surviving control token in the owner view,
// DELETE only, second fresh object for reportable.
func cmdVerifyWriteMarkerless(fs *flagSet, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	if wm := strings.ToUpper(fs.values["--write-method"]); wm != "" && wm != "DELETE" {
		fmt.Fprintln(stderr, "ERROR: markerless mode is DELETE only")
		return 2
	}
	for _, flag := range []string{"--marker-file", "--read-body",
		"--write-body", "--restore-method", "--restore-url",
		"--restore-body", "--out-dir", "--json-out",
		"--post-reads", "--settle-ms"} {
		if fs.values[flag] != "" {
			fmt.Fprintf(stderr, "ERROR: %s is not supported in markerless mode; refusing to silently ignore it\n", flag)
			return 2
		}
	}
	if rm := strings.ToUpper(fs.values["--read-method"]); rm != "" && rm != "GET" {
		fmt.Fprintln(stderr, "ERROR: markerless mode reads the owner view with GET only")
		return 2
	}
	ownerLabel, asLabel := fs.values["--owner"], fs.values["--as"]
	owner, ok := loadIdentity(fs.values["--identities"], ownerLabel, stderr)
	if !ok {
		return 2
	}
	as, ok := loadIdentity(fs.values["--identities"], asLabel, stderr)
	if !ok {
		return 2
	}
	engine := fs.engine(true)
	start := time.Now()
	defer func() {
		fmt.Fprintf(stdout, "  elapsed: %d ms\n", time.Since(start).Milliseconds())
	}()
	fmt.Fprintln(stdout, "Markerless delete BOLA verification — composite object token + surviving control in owner view")
	run := func(writeURL, objectToken string) (stateverify.MarkerlessResult, error) {
		return stateverify.RunMarkerlessDelete(context.Background(), stateverify.MarkerlessInput{
			Engine: engine, Owner: *owner, As: *as,
			Read:         jsonExchange(ownerLabel, "GET", fs.values["--read-url"], ""),
			WriteURL:     writeURL,
			ObjectToken:  objectToken,
			ControlToken: fs.values["--control-token"],
		})
	}
	first, err := run(fs.values["--write-url"], fs.values["--object-token"])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "  run 1: %s %s cleanup_verified=%v — %s\n",
		first.Decision.Verdict, gqlClassOrDash(first.Decision), first.CleanupVerified, first.Decision.Reason)
	if first.Decision.Verdict != oracle.Confirmed {
		if first.Decision.Verdict == oracle.Inconclusive {
			return 3
		}
		return 0
	}
	if fs.values["--second-write-url"] == "" || fs.values["--second-object-token"] == "" {
		fmt.Fprintln(stdout, "  CANDIDATE only: confirmed once; supply --second-write-url/--second-object-token with a fresh owned object to reproduce")
		return 3
	}
	second, err := run(fs.values["--second-write-url"], fs.values["--second-object-token"])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: second run refused: %v\n", err)
		return 3
	}
	fmt.Fprintf(stdout, "  run 2: %s %s cleanup_verified=%v — %s\n",
		second.Decision.Verdict, gqlClassOrDash(second.Decision), second.CleanupVerified, second.Decision.Reason)
	combined := oracle.CombineMarkerless(first.Decision, second.Decision)
	if combined.Reportable && first.CleanupVerified && second.CleanupVerified {
		fmt.Fprintf(stdout, "  REPORTABLE: %s (%s) confirmed twice, cleanup verified\n", combined.Verdict, combined.Class)
		return 1
	}
	fmt.Fprintf(stdout, "  NOT REPORTABLE: %s — %s\n", combined.Verdict, combined.Reason)
	return 3
}
