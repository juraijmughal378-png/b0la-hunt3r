package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// cmdReplay is the Week 3 cross-identity replay flow:
// the owner's recorded requests are replayed as another
// identity (twice — second clean run), the oracle judges
// each pair, and reportable confirmations get an
// evidence pack written to --out-dir.
//
// Canary markers found in the owner's recorded responses
// are registered to the owner: a marker the owner planted
// in a private object, seen in the other identity's
// replayed response, is deterministic proof. Scope is
// localhost labs by default; --allow adds hosts the
// operator is authorised to test. Non-destructive
// methods only unless --allow-writes is given.
//
// Baseline: the accessed-as identity's own recorded
// response bodies downgrade shared values (a value bob
// already legitimately sees proves nothing when it
// appears in a replay). They are taken from exchanges
// labelled as the accessed-as identity in the positional
// exports, plus any --baseline-export files (repeatable;
// each must contain exchanges labelled as that identity,
// or the run refuses rather than silently judging
// without the baseline the operator asked for).
func cmdReplay(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r replay --identities <identities.yaml> --owner <label> --as <label> [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--baseline-export <export.json>] <owner-export.json> [...]"
	var identitiesPath, ownerLabel, asLabel, outDir, jsonOut string
	var allowHosts []string
	allowWrites := false
	var exports, baselineExports []string
	seen := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		// Wave 12: --name=value is accepted, duplicates are
		// usage errors (except repeatable --allow and
		// --baseline-export), and an empty or spaced
		// flag-like value is a missing value.
		name, gluedValue, glued := strings.Cut(argv[i], "=")
		if strings.HasPrefix(name, "--") && name != "--allow" &&
			name != "--baseline-export" {
			if seen[name] {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			seen[name] = true
		}
		next := func() (string, bool) {
			if glued {
				if gluedValue == "" {
					fmt.Fprintln(stderr, usage)
					return "", false
				}
				return gluedValue, true
			}
			if i+1 >= len(argv) || argv[i+1] == "" ||
				strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, usage)
				return "", false
			}
			i++
			return argv[i], true
		}
		var ok bool
		switch name {
		case "--identities":
			identitiesPath, ok = next()
		case "--owner":
			ownerLabel, ok = next()
		case "--as":
			asLabel, ok = next()
		case "--out-dir":
			outDir, ok = next()
		case "--json-out":
			jsonOut, ok = next()
		case "--allow":
			var v string
			v, ok = next()
			if ok {
				allowHosts = append(allowHosts, strings.Split(v, ",")...)
			}
		case "--baseline-export":
			var v string
			v, ok = next()
			if ok {
				baselineExports = append(baselineExports, v)
			}
		case "--allow-writes":
			if glued {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			allowWrites, ok = true, true
		default:
			if strings.HasPrefix(argv[i], "-") {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			exports, ok = append(exports, argv[i]), true
		}
		if !ok {
			return 2
		}
	}
	if identitiesPath == "" || ownerLabel == "" || asLabel == "" || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if ownerLabel == asLabel {
		fmt.Fprintln(stderr, "ERROR: --owner and --as must differ")
		return 2
	}
	ids, err := identities.LoadIdentities(identitiesPath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, identitiesPath))
		return 2
	}
	var as *models.Identity
	for i := range ids {
		if ids[i].Label == asLabel {
			as = &ids[i]
		}
	}
	if as == nil {
		fmt.Fprintf(stderr, "ERROR: identity %q not in the identities file\n", asLabel)
		return 2
	}
	recorded := loadExports(exports, stderr)
	if recorded == nil {
		return 2
	}
	var ownerExchanges []models.Exchange
	// Accessed-as baseline bodies (see header comment).
	// Capped so a huge export cannot make every judge
	// call scan unbounded text; the count is printed so
	// the operator can see what the oracle judged
	// against.
	const maxBaselineBodies = 1024
	var baselineBodies []string
	baselineTotal := 0
	addBaseline := func(exchanges []models.Exchange) int {
		added := 0
		for _, ex := range exchanges {
			if ex.IdentityLabel == asLabel && ex.ResponseBody != "" {
				added++
				baselineTotal++
				if len(baselineBodies) < maxBaselineBodies {
					baselineBodies = append(baselineBodies, ex.ResponseBody)
				}
			}
		}
		return added
	}
	addBaseline(recorded)
	if len(baselineExports) > 0 {
		baselineRecorded := loadExports(baselineExports, stderr)
		if baselineRecorded == nil {
			return 2
		}
		if addBaseline(baselineRecorded) == 0 {
			fmt.Fprintf(stderr, "ERROR: no exchanges recorded as %q in --baseline-export files; refusing to judge without the requested baseline\n", asLabel)
			return 2
		}
	}
	if baselineTotal > len(baselineBodies) {
		fmt.Fprintf(stderr, "WARNING: baseline capped at %d of %d bodies; shared-value downgrade may miss values only in the dropped bodies\n",
			len(baselineBodies), baselineTotal)
	}
	registry := canary.NewRegistry()
	for _, ex := range recorded {
		if ex.IdentityLabel != ownerLabel {
			continue
		}
		ownerExchanges = append(ownerExchanges, ex)
		for _, marker := range canary.FindMarkers(ex.ResponseBody) {
			_ = registry.Register(canary.Canary{
				Marker: marker, OwnerLabel: ownerLabel, SourceEndpoint: ex.URL,
			})
		}
	}
	if len(ownerExchanges) == 0 {
		fmt.Fprintf(stderr, "ERROR: no exchanges recorded as %q in the exports\n", ownerLabel)
		return 2
	}

	sc := scope.DefaultScope()
	for _, h := range allowHosts {
		sc.AllowedHosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	engine := replay.NewEngine(replay.Options{Scope: sc, AllowStateChanging: allowWrites})

	fmt.Fprintln(stdout, "Cross-identity replay (Week 3) — oracle verdicts, second clean run required")
	fmt.Fprintf(stdout, "  owner: %s  accessed-as: %s  recorded requests: %d  canaries registered: %d  baseline bodies: %d\n",
		ownerLabel, asLabel, len(ownerExchanges), registry.Len(), len(baselineBodies))
	if len(baselineBodies) == 0 {
		// No accessed-as baseline: the shared-object
		// downgrade cannot fire, so a confirmation here
		// cannot rule out that the object is shared with
		// the accessed-as identity by design (live crAPI
		// community post, 2026-12-16: mechanically
		// CONFIRMED, analyst-downgraded because bob
		// legitimately received it via the feed). Warn
		// loudly; the verdict itself is unchanged.
		fmt.Fprintf(stderr, "WARNING: no baseline bodies for %q — shared-object access cannot be ruled out; record %s's own traffic (feeds/lists included) and pass --baseline-export before reporting a confirmation\n",
			asLabel, asLabel)
	}
	confirmed, inconclusive, refused, skipped := 0, 0, 0, 0
	var rows []matrixRow
	for _, ex := range ownerExchanges {
		// Owner private values from the recorded response
		// (live crAPI fix 2026-12-16): without these only
		// canary markers could ever confirm.
		privateValues := oracle.ExtractPrivateValues(ex.ResponseBody, ex.URL, ex.RequestBody)
		judge := func(res replay.Result, negBody, unauthBody string, negFailed, unauthFailed bool) oracle.Decision {
			return oracle.Judge(oracle.Input{
				OwnerLabel: ownerLabel, AccessedAs: asLabel,
				Replay: res, Registry: registry,
				PrivateValues:       privateValues,
				BaselineBodies:      baselineBodies,
				NegativeControlBody: negBody, UnauthenticatedBody: unauthBody,
				NegativeControlFailed: negFailed, UnauthenticatedFailed: unauthFailed,
				OwnerStatus: ex.Status,
			})
		}
		first, err := engine.Replay(context.Background(), ex, *as)
		if err != nil {
			skipped++
			fmt.Fprintf(stdout, "  SKIP %s %s — %v\n", ex.Method, models.RedactURL(ex.URL), err)
			continue
		}
		second, err := engine.Replay(context.Background(), ex, *as)
		if err != nil {
			skipped++
			fmt.Fprintf(stdout, "  SKIP %s %s — %v\n", ex.Method, models.RedactURL(ex.URL), err)
			continue
		}
		decision := confirmTwiceBound(judge(first, "", "", false, false), judge(second, "", "", false, false), first.Exchange, second.Exchange)
		var negControl, unauth *replay.Result
		if decision.Reportable {
			// Gemini review controls: rule out reflected
			// input and public access before reporting.
			// Wave 14C fail-closed: a control leg that
			// errors, gets no/5xx response, is refused
			// before it can echo, or has no probe value
			// downgrades to INCONCLUSIVE/control_failed —
			// its empty body is not a clean control.
			probe := ""
			if markers := canary.FindMarkers(first.Exchange.ResponseBody); len(markers) > 0 {
				probe = markers[0]
			} else if decision.Rule == oracle.RuleCanaryMarker {
				// Encoded-spelling leak (base64/hex/entity):
				// FindMarkers sees only the raw spelling, so
				// find the deciding registered marker by the
				// oracle's own spelling matching.
				for _, c := range registry.All() {
					if strings.EqualFold(c.OwnerLabel, ownerLabel) &&
						oracle.ContainsValue(first.Exchange.ResponseBody, c.Marker) {
						probe = c.Marker
						break
					}
				}
			}
			if probe == "" && len(privateValues) > 0 {
				// Same controls for private-value proof:
				// probe reflection with the deciding value
				// itself, not an arbitrary extracted one.
				probe = decidingProbe(decision, first.Exchange.ResponseBody, privateValues)
			}
			negBody, negFailed := "", true
			if probe != "" {
				// Negative control: marker in a junk
				// parameter to a control path that holds
				// no object. If it echoes back, the
				// server reflects input. (Same-endpoint
				// control would false-downgrade: a truly
				// vulnerable endpoint returns the marker
				// from the object, not from reflection.)
				if controlURL, err := parseControlURL(ex.URL, probe); err == nil {
					junk := ex
					junk.URL = controlURL
					res, err := engine.Replay(context.Background(), junk, *as)
					if err == nil {
						negControl = &res
					}
					negBody, negFailed = controlLegOutcome(negControl, err, true)
				}
			}
			anon := models.Identity{Label: "unauthenticated"}
			unauthRes, unauthErr := engine.Replay(context.Background(), ex, anon)
			if unauthErr == nil {
				unauth = &unauthRes
			}
			unauthBody, unauthFailed := controlLegOutcome(unauth, unauthErr, false)
			decision = confirmTwiceBound(
				judge(first, negBody, unauthBody, negFailed, unauthFailed),
				judge(second, negBody, unauthBody, negFailed, unauthFailed),
				first.Exchange, second.Exchange)
			if decision.Reportable {
				// Cache-leak control (Kimi review): a
				// shared cache serving A's representation
				// to B is a different bug from a missing
				// ownership check. Fresh conditions must
				// still confirm, else downgrade — including
				// when the fresh leg itself cannot run
				// (wave 14C: unrun is not clean).
				fresh, err := engine.ReplayFresh(context.Background(), ex, *as)
				if err != nil {
					decision = oracle.ClassifyCache(decision, oracle.Decision{
						Verdict: oracle.Inconclusive, Rule: oracle.RuleTransportError,
						OwnerLabel: ownerLabel, AccessedAs: asLabel,
						Reason: "cache-busted fresh leg could not run",
					})
				} else {
					decision = oracle.ClassifyCache(decision,
						judge(fresh, negBody, unauthBody, negFailed, unauthFailed))
				}
			}
		}
		fmt.Fprintf(stdout, "  %s %s %s — %s\n", decision.Verdict, ex.Method, models.RedactURL(ex.URL), decision.Reason)
		// Wave 19A class honesty (the wave8A gap left in
		// replay): only CONFIRMED earns a finding class in
		// the exported row. Clearing only beside
		// NOT_CONFIRMED leaked the oracle's would-be class
		// (object_read, or cache_leak after the cache
		// downgrade) beside INCONCLUSIVE. Reportable is
		// likewise gated on CONFIRMED so the row, the
		// summary count and the evidence pack can never
		// claim a finding the verdict did not prove.
		reportable := decision.Reportable && decision.Verdict == oracle.Confirmed
		rows = append(rows, matrixRow{
			Name: ex.Method + " " + models.RedactURL(ex.URL), Method: ex.Method,
			Verdict: string(decision.Verdict), Class: honestClass(decision.Verdict, decision.Class),
			Reportable: reportable,
			Candidate:  decision.Verdict == oracle.Confirmed && !reportable,
			Detail:     decision.Reason,
		})
		switch {
		case reportable:
			confirmed++
			if outDir != "" {
				baselineCount := len(baselineBodies)
				pack, err := evidence.Build(evidence.Input{
					Decision: decision, Baseline: ex, First: first, Second: second,
					WritesUsed: allowWrites, NegativeControl: negControl,
					Unauthenticated: unauth, BaselineBodyCount: &baselineCount,
				})
				if err != nil {
					fmt.Fprintf(stderr, "ERROR: evidence pack: %v\n", err)
					return 1
				}
				// One subdir per finding: writing every
				// pack into outDir itself let finding 2
				// silently overwrite finding 1 (found
				// live 2026-12-20, crAPI replay with 2
				// reportable findings — only the last
				// pack survived).
				packDir := filepath.Join(outDir, evidencePackDirName(confirmed, ex))
				if err := writeEvidencePack(packDir, pack); err != nil {
					fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, packDir, outDir))
					return 1
				}
				fmt.Fprintln(stdout, "    evidence pack written")
			}
		case decision.Verdict == oracle.Inconclusive:
			inconclusive++
		default:
			refused++
		}
	}
	fmt.Fprintf(stdout, "  reportable findings: %d  inconclusive: %d  not confirmed: %d  skipped: %d\n",
		confirmed, inconclusive, refused, skipped)
	if jsonOut != "" {
		raw, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		if err := writeFileAtomicPerm(jsonOut, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write json-out: %s\n", errNoEcho(err, jsonOut))
			return 1
		}
		fmt.Fprintln(stdout, "  replay JSON written")
	}
	if confirmed > 0 {
		return 1 // findings present: non-zero for CI gating
	}
	return 0
}

// writeEvidencePack is the cmd-side name for the one
// pack writer (replay, write and action commands):
// evidence.WritePack anchors the pack directory by
// descriptor so a planted or swapped symlink at the
// pack path cannot redirect artefacts or the manifest
// seal outside the chosen tree (wave 20C, 2026-12-22).
func writeEvidencePack(dir string, pack evidence.Pack) error {
	return evidence.WritePack(dir, pack)
}

// decidingProbe returns the private value that decided
// a confirmed decision (matching field, present in the
// replayed body), falling back to any extracted value
// present in the body, then the first extracted value.
// The negative-control probe must carry the deciding
// value: probing a different value cannot downgrade
// the proof that actually confirmed.
func decidingProbe(decision oracle.Decision, body string, values []oracle.PrivateValue) string {
	for _, pv := range values {
		if pv.Field == decision.Field && oracle.ContainsValue(body, pv.Value) {
			return pv.Value
		}
	}
	for _, pv := range values {
		if oracle.ContainsValue(body, pv.Value) {
			return pv.Value
		}
	}
	if len(values) > 0 {
		return values[0].Value
	}
	return ""
}

// evidencePackDirName names one finding's pack
// directory: finding-<n>-<method>-<path slug>. The
// counter guarantees uniqueness even when two findings
// share a path; the slug keeps the directory
// recognisable without carrying query strings or IDs
// longer than a path segment.
func evidencePackDirName(n int, ex models.Exchange) string {
	// Method sanitised like segments: a hostile method
	// string must not traverse out of the pack dir.
	var methodClean strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(ex.Method)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			methodClean.WriteRune(r)
		} else {
			methodClean.WriteByte('-')
		}
	}
	slug := strings.Trim(methodClean.String(), "-")
	if u, err := url.Parse(ex.URL); err == nil {
		for _, seg := range strings.Split(u.Path, "/") {
			if seg == "" {
				continue
			}
			// Fold ID/token segments first: a pack
			// directory name must not carry the object
			// ID (or a token-shaped segment) verbatim.
			seg = models.FoldPathSegment(seg)
			// FoldPathSegment leaves UUID/ObjectId/
			// numeric IDs to the caller's own rule;
			// here that rule is: digit-bearing long or
			// all-digit segments are IDs, not route.
			if seg != "{id}" && seg != "{redacted}" {
				digits, letters := 0, 0
				for _, r := range seg {
					switch {
					case r >= '0' && r <= '9':
						digits++
					case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
						letters++
					}
				}
				if digits > 0 && (letters == 0 || len(seg) >= 4) {
					// Short alphanumeric IDs (abc123)
					// fold too; version segments
					// (v2) are shorter than 4.
					seg = "{id}"
				}
			}
			var clean strings.Builder
			for _, r := range strings.ToLower(seg) {
				if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
					clean.WriteRune(r)
				} else {
					clean.WriteByte('-')
				}
			}
			part := strings.Trim(clean.String(), "-")
			if len(part) > 24 {
				part = part[:24]
			}
			if part != "" {
				slug += "-" + part
			}
			if len(slug) > 72 {
				break
			}
		}
	}
	if slug == "" {
		slug = "finding"
	}
	return fmt.Sprintf("finding-%d-%s", n, slug)
}

// controlLegOutcome judges whether a reflection/public
// control leg actually ran cleanly enough to rule
// anything out (wave 14C fail-closed controls, parity
// with internal/bfla): an errored leg, a transport
// error, no/invalid status or a 5xx is a failed control,
// and a reflection leg refused with 401/403 never tested
// echo. A 404/3xx/2xx body without the proof is clean;
// an unauthenticated 401/403 is clean (not public). The
// body is returned either way so a proof visible even in
// a failed leg still downgrades by its specific rule.
func controlLegOutcome(res *replay.Result, err error, reflection bool) (body string, failed bool) {
	if err != nil || res == nil {
		return "", true
	}
	body = res.Exchange.ResponseBody
	status := res.Exchange.Status
	switch {
	case res.TransportErr != "", status < 100, status > 599, status >= 500:
		return body, true
	case reflection && (status == 401 || status == 403):
		return body, true
	}
	return body, false
}
