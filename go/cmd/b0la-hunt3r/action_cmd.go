package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bfla"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canaryfile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// cmdVerifyAction is the vertical (BFLA) confirmation
// probe, the 181st CLI command: one recorded privileged
// request is run as the admin (baseline), replayed as a
// low-privilege identity, replayed unauthenticated,
// checked against a reflection control, and replayed
// as the low-privilege identity a second clean time.
// internal/bfla judges deterministically: CONFIRMED
// only on proof value / admin-verified state effect,
// never on status, size or timing similarity.
//
// Exit codes mirror verify-write: 0 not confirmed, 1
// reportable finding (confirmed twice), 2 usage or
// safety refusal (no traffic), 3 inconclusive.
func cmdVerifyAction(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r verify-action --identities <f> --admin <label> --as <label> [--method <GET|POST|PUT|PATCH|DELETE>] --url <url> [--body <body, may contain {{marker}}>] [--header <Name: value>]... [--marker-file <path>] [--expect-contains <value>] [--expect-absent <value>] [--verify-url <url, may contain {{marker}}>] [--restore-method <m>] [--restore-url <url>] [--restore-body <body>] [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--json-out <file>]"
	fs, ok := parseFlags(argv,
		[]string{"--identities", "--admin", "--as", "--method", "--url", "--body", "--header",
			"--marker-file", "--expect-contains", "--expect-absent", "--verify-url",
			"--restore-method", "--restore-url", "--restore-body", "--allow",
			"--out-dir", "--json-out"},
		[]string{"--allow-writes"}, usage, stderr)
	if !ok {
		return 2
	}
	if !fs.require("--identities", "--admin", "--as", "--url") {
		return 2
	}
	adminLabel, asLabel := fs.values["--admin"], fs.values["--as"]
	if adminLabel == asLabel {
		fmt.Fprintln(stderr, "ERROR: --admin and --as must differ")
		return 2
	}
	method := strings.ToUpper(strings.TrimSpace(fs.values["--method"]))
	if method == "" {
		method = "GET"
	}
	restoreMethod := strings.ToUpper(strings.TrimSpace(fs.values["--restore-method"]))
	if fs.values["--restore-url"] != "" && restoreMethod == "" {
		restoreMethod = "PUT"
	}
	// State-changing traffic needs the explicit opt-in,
	// refused before identities are even loaded.
	for _, m := range []string{method, restoreMethod} {
		if m != "" && !replay.NonDestructive(m) && !fs.bools["--allow-writes"] {
			fmt.Fprintf(stderr, "ERROR: %s is state-changing; pass --allow-writes to opt in explicitly (no traffic sent)\n", m)
			return 2
		}
	}
	var headers []models.HeaderRecord
	hasContentType := false
	for _, raw := range fs.headers {
		name, value, found := strings.Cut(raw, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !found || name == "" {
			fmt.Fprintln(stderr, "ERROR: --header must be 'Name: value' (value withheld)")
			return 2
		}
		if !replay.CarryableHeader(name) {
			// Replay carries only allowlisted recorded
			// header values (lane B); refuse loudly
			// instead of silently sending a different
			// request than the operator wrote. Per-
			// identity headers belong in the identities
			// file.
			fmt.Fprintln(stderr, "ERROR: --header name is not on the replay carry allowlist (negotiation/content/version headers only; put per-identity headers in the identities file)")
			return 2
		}
		if !replay.CarryableHeaderValue(name, value) {
			// The value must fit the header's own
			// grammar or replay would drop it
			// silently (echo review 2026-12-23).
			fmt.Fprintln(stderr, "ERROR: --header value does not fit that header's grammar and would not be carried (value withheld)")
			return 2
		}
		if strings.EqualFold(name, "Content-Type") {
			hasContentType = true
		}
		headers = append(headers, models.HeaderRecord{Name: name, Present: true, Value: value})
	}
	if fs.values["--body"] != "" && !hasContentType {
		headers = append(headers, models.HeaderRecord{
			Name: "Content-Type", Present: true, Value: "application/json",
		})
	}
	marker := ""
	if path := fs.values["--marker-file"]; path != "" {
		m, err := canaryfile.Read(path)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: read marker file: %s\n", errNoEcho(err, path))
			return 2
		}
		if okPerm, detail := canaryfile.CheckPermissions(path); !okPerm {
			fmt.Fprintf(stderr, "WARNING: marker file permissions: %s\n", detail)
		}
		marker = m
	}
	admin, ok := loadIdentity(fs.values["--identities"], adminLabel, stderr)
	if !ok {
		return 2
	}
	low, ok := loadIdentity(fs.values["--identities"], asLabel, stderr)
	if !ok {
		return 2
	}
	// Declared role tags are enforced before any
	// traffic: --admin must be role admin and --as must
	// not be, when the operator declared roles at all.
	if err := identities.CheckFunctionRoles(*admin, *low); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v (no traffic sent)\n", err)
		return 2
	}
	var restore *models.Exchange
	if fs.values["--restore-url"] != "" {
		r := models.Exchange{
			Method: restoreMethod, URL: fs.values["--restore-url"],
			RequestBody: fs.values["--restore-body"],
		}
		if r.RequestBody != "" {
			r.RequestHeaders = []models.HeaderRecord{
				{Name: "Content-Type", Present: true, Value: "application/json"},
			}
		}
		restore = &r
	}

	start := time.Now()
	fmt.Fprintln(stdout, "Vertical (BFLA) function-level verification — proof value or admin-verified effect is the proof, status codes are not")
	fmt.Fprintf(stdout, "  admin: %s  low-privilege: %s  action: %s %s\n",
		adminLabel, asLabel, method, maskProof(fs.values["--url"], fs, marker))

	res, err := bfla.Run(context.Background(), bfla.Input{
		Engine: fs.engine(fs.bools["--allow-writes"]),
		Admin:  *admin, Low: *low,
		Request: models.Exchange{
			Method: method, URL: fs.values["--url"],
			RequestBody: fs.values["--body"], RequestHeaders: headers,
		},
		Marker:         marker,
		ExpectContains: fs.values["--expect-contains"],
		ExpectAbsent:   fs.values["--expect-absent"],
		VerifyURL:      fs.values["--verify-url"],
		Restore:        restore,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	for _, leg := range res.Legs {
		fmt.Fprintf(stdout, "  %-28s %-16s %s %s -> %d  proof: %s\n",
			leg.Name, leg.Identity, leg.Result.Trace.Method,
			maskProof(leg.Result.Trace.URL, fs, marker),
			leg.Result.Exchange.Status, leg.ProofPresent)
	}
	d := res.Decision
	classStr := honestClass(d.Verdict, d.Class) // only CONFIRMED earns a class
	fmt.Fprintf(stdout, "  %s (%s, rule %s) — %s\n", d.Verdict, classOrDash(classStr), d.Rule, d.Reason)
	if res.CleanupApplicable {
		fmt.Fprintf(stdout, "  cleanup verified: %v — %s\n", res.CleanupVerified, res.CleanupDetail)
	}
	fmt.Fprintf(stdout, "  elapsed: %d ms\n", time.Since(start).Milliseconds())

	if out := fs.values["--json-out"]; out != "" {
		row := matrixRow{
			Name: method + " " + maskProof(fs.values["--url"], fs, marker), Kind: "function", Method: method,
			Verdict: string(d.Verdict), Class: classStr,
			Reportable:      d.Reportable,
			Candidate:       d.Verdict == oracle.Confirmed && !d.Reportable,
			CleanupVerified: res.CleanupVerified,
			Detail:          d.Reason,
			DurationMillis:  time.Since(start).Milliseconds(),
		}
		raw, err := json.MarshalIndent(row, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		if err := writeFileAtomicPerm(out, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write json-out: %s\n", errNoEcho(err, out))
			return 1
		}
		fmt.Fprintln(stdout, "  verify-action JSON written")
	}

	if d.Reportable {
		fmt.Fprintf(stdout, "  REPORTABLE FINDING: %s (%s) — reproduced on second clean run\n", d.Class, d.Rule)
		if outDir := fs.values["--out-dir"]; outDir != "" {
			legs := make([]evidence.FunctionLeg, 0, len(res.Legs))
			for _, leg := range res.Legs {
				legs = append(legs, evidence.FunctionLeg{
					Name: leg.Name, Identity: leg.Identity,
					Method: leg.Result.Trace.Method, URL: leg.Result.Trace.URL,
					Status:       leg.Result.Exchange.Status,
					ProofPresent: leg.ProofPresent, Trace: leg.Trace,
				})
			}
			pack, err := evidence.Build(evidence.Input{
				Decision: d, Baseline: res.Admin.Exchange,
				First: res.LowFirst, Second: res.LowSecond,
				WritesUsed:      fs.bools["--allow-writes"],
				NegativeControl: &res.Reflection,
				Unauthenticated: &res.Unauth,
				Function: &evidence.FunctionEvidence{
					AdminLabel: adminLabel, LowLabel: asLabel,
					ProofKind: res.ProofKind, ProofHash: res.ProofHash,
					Legs:              legs,
					CleanupApplicable: res.CleanupApplicable,
					CleanupVerified:   res.CleanupVerified,
					CleanupDetail:     res.CleanupDetail,
					RedactValues:      res.RedactValues,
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
		return 1
	}
	if d.Verdict == oracle.Inconclusive {
		return 3
	}
	return 0
}

// maskProof masks canary markers and operator-declared
// proof values in a URL before printing.
func maskProof(s string, fs *flagSet, marker string) string {
	s = replay.MaskCanaries(s)
	for _, v := range []string{marker, fs.values["--expect-contains"], fs.values["--expect-absent"]} {
		if v != "" {
			sum := sha256.Sum256([]byte(v))
			s = strings.ReplaceAll(s, v, "proof-sha256:"+hex.EncodeToString(sum[:]))
		}
	}
	return s
}
