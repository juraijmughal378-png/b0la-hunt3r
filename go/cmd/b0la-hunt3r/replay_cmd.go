package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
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
func cmdReplay(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r replay --identities <identities.yaml> --owner <label> --as <label> [--allow <host,host>] [--allow-writes] [--out-dir <dir>] <owner-export.json> [...]"
	var identitiesPath, ownerLabel, asLabel, outDir, jsonOut string
	var allowHosts []string
	allowWrites := false
	var exports []string
	for i := 0; i < len(argv); i++ {
		next := func() (string, bool) {
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return "", false
			}
			i++
			return argv[i], true
		}
		var ok bool
		switch argv[i] {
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
		case "--allow-writes":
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
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	var as *models.Identity
	for i := range ids {
		if ids[i].Label == asLabel {
			as = &ids[i]
		}
	}
	if as == nil {
		fmt.Fprintf(stderr, "ERROR: identity %q not in %s\n", asLabel, identitiesPath)
		return 2
	}
	recorded := loadExports(exports, stderr)
	if recorded == nil {
		return 2
	}
	var ownerExchanges []models.Exchange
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
	fmt.Fprintf(stdout, "  owner: %s  accessed-as: %s  recorded requests: %d  canaries registered: %d\n",
		ownerLabel, asLabel, len(ownerExchanges), registry.Len())
	confirmed, inconclusive, refused, skipped := 0, 0, 0, 0
	var rows []matrixRow
	for _, ex := range ownerExchanges {
		judge := func(res replay.Result, negBody, unauthBody string) oracle.Decision {
			return oracle.Judge(oracle.Input{
				OwnerLabel: ownerLabel, AccessedAs: asLabel,
				Replay: res, Registry: registry,
				NegativeControlBody: negBody, UnauthenticatedBody: unauthBody,
			})
		}
		first, err := engine.Replay(context.Background(), ex, *as)
		if err != nil {
			skipped++
			fmt.Fprintf(stdout, "  SKIP %s %s — %v\n", ex.Method, ex.URL, err)
			continue
		}
		second, err := engine.Replay(context.Background(), ex, *as)
		if err != nil {
			skipped++
			fmt.Fprintf(stdout, "  SKIP %s %s — %v\n", ex.Method, ex.URL, err)
			continue
		}
		decision := oracle.ConfirmTwice(judge(first, "", ""), judge(second, "", ""))
		var negControl, unauth *replay.Result
		if decision.Reportable {
			// Gemini review controls: rule out reflected
			// input and public access before reporting.
			markers := canary.FindMarkers(first.Exchange.ResponseBody)
			if len(markers) > 0 {
				// Negative control: marker in a junk
				// parameter to a control path that holds
				// no object. If it echoes back, the
				// server reflects input. (Same-endpoint
				// control would false-downgrade: a truly
				// vulnerable endpoint returns the marker
				// from the object, not from reflection.)
				junk := ex
				if u, err := url.Parse(ex.URL); err == nil {
					junk.URL = u.Scheme + "://" + u.Host +
						"/b0la-negative-control?test=" + markers[0]
				}
				if res, err := engine.Replay(context.Background(), junk, *as); err == nil {
					negControl = &res
				}
				anon := models.Identity{Label: "unauthenticated"}
				if res, err := engine.Replay(context.Background(), ex, anon); err == nil {
					unauth = &res
				}
				negBody, unauthBody := "", ""
				if negControl != nil {
					negBody = negControl.Exchange.ResponseBody
				}
				if unauth != nil {
					unauthBody = unauth.Exchange.ResponseBody
				}
				decision = oracle.ConfirmTwice(
					judge(first, negBody, unauthBody), judge(second, negBody, unauthBody))
				if decision.Reportable {
					// Cache-leak control (Kimi review): a
					// shared cache serving A's representation
					// to B is a different bug from a missing
					// ownership check. Fresh conditions must
					// still confirm, else downgrade.
					if fresh, err := engine.ReplayFresh(context.Background(), ex, *as); err == nil {
						decision = oracle.ClassifyCache(decision, judge(fresh, negBody, unauthBody))
					}
				}
			}
		}
		fmt.Fprintf(stdout, "  %s %s %s — %s\n", decision.Verdict, ex.Method, ex.URL, decision.Reason)
		rows = append(rows, matrixRow{
			Name: ex.Method + " " + ex.URL, Method: ex.Method,
			Verdict: string(decision.Verdict), Class: string(decision.Class),
			Reportable: decision.Reportable,
			Candidate:  decision.Verdict == oracle.Confirmed && !decision.Reportable,
			Detail:     decision.Reason,
		})
		switch {
		case decision.Reportable:
			confirmed++
			if outDir != "" {
				pack, err := evidence.Build(evidence.Input{
					Decision: decision, Baseline: ex, First: first, Second: second,
					WritesUsed: allowWrites, NegativeControl: negControl,
					Unauthenticated: unauth,
				})
				if err != nil {
					fmt.Fprintf(stderr, "ERROR: evidence pack: %v\n", err)
					return 1
				}
				if err := writeEvidencePack(outDir, pack); err != nil {
					fmt.Fprintf(stderr, "ERROR: %v\n", err)
					return 1
				}
				fmt.Fprintf(stdout, "    evidence pack written to %s\n", outDir)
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
		if err := os.WriteFile(jsonOut, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write json-out: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "  replay JSON written to %s\n", jsonOut)
	}
	if confirmed > 0 {
		return 1 // findings present: non-zero for CI gating
	}
	return 0
}

func writeEvidencePack(dir string, pack evidence.Pack) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{
		"evidence-pack.json": pack.ContractJSON,
		"report.md":          []byte(pack.Markdown),
		"replay.sh":          []byte(pack.ReplayScript),
	}
	if pack.HTML != "" {
		files["report.html"] = []byte(pack.HTML)
	}
	if sarifRaw, err := pack.SARIF(); err == nil {
		files["report.sarif"] = sarifRaw
	}
	for name, data := range files {
		mode := os.FileMode(0o644)
		if name == "replay.sh" {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			return err
		}
	}
	return nil
}
