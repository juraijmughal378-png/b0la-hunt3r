// Package evidence builds the replayable evidence pack
// for a reportable oracle decision: a proofcontract.Pack
// (validated before it is returned — a pack that fails
// the contract is an error, never shipped), a Markdown
// report, and a standalone replay script.
//
// Redaction discipline: raw canary markers and auth
// values never appear in any artefact. Markers are
// SHA-256 hashes; the replay script reads the accessed-as
// credential from an environment variable at run time.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// ToolName/ToolVersion stamp generated packs.
const (
	ToolName    = "b0la-hunt3r"
	ToolVersion = "0.1.0"
)

// DefaultRemediation is the fix recommendation carried
// by every BOLA pack unless the operator overrides it.
const DefaultRemediation = "Enforce object-level authorization in the data layer on every request: " +
	"scope the object lookup itself by the owner/tenant taken from the verified " +
	"session (never from the request body, header or path), so an object the " +
	"caller does not own simply does not exist for them; deny by default and " +
	"return 404 (not 403) for non-owned objects so existence is not leaked. " +
	"Apply the same scoped lookup to read, update and delete handlers alike, " +
	"and add a two-user regression test (owner creates, other identity must " +
	"fail to read, update and delete) for every object endpoint."

// Input is one confirmed finding's raw material: the
// owner's baseline exchange, the two cross-identity
// replay results, and the combined oracle decision.
type Input struct {
	Decision    oracle.Decision
	Baseline    models.Exchange // owner's own fetch
	First       replay.Result
	Second      replay.Result
	Severity    string // default "high"
	Remediation string // default DefaultRemediation
	WritesUsed  bool   // true only if state-changing replay was opted in
	// AccessedBaseline is B fetching B's own object (the
	// comparison-matrix third leg). Optional; when nil
	// the matrix says so plainly.
	AccessedBaseline *models.Exchange
	// NegativeControl / Unauthenticated are the control
	// responses that ruled out reflection and public
	// access (Gemini review 2026-12-14). Optional.
	NegativeControl *replay.Result
	Unauthenticated *replay.Result
	// Write carries state-verification evidence for
	// write/delete findings. Optional; when set, the
	// Markdown gains pre/post state hashes, the write
	// trace summary, verdict class and cleanup result.
	Write *WriteEvidence
}

// WriteEvidence is the state-verification record of a
// write/delete finding (hashes only, never raw bodies).
type WriteEvidence struct {
	Method          string
	PreStateHash    string
	PostStateHash   string
	PreStatus       int
	PostStatus      int
	CleanupVerified bool
	CleanupDetail   string
}

// Pack is the generated evidence bundle.
type Pack struct {
	Contract     proofcontract.Pack
	ContractJSON []byte
	Markdown     string
	// HTML is a standalone, self-contained HTML report
	// (inline CSS, no external assets) carrying the same
	// redacted evidence as the Markdown report.
	HTML         string
	ReplayScript string
}

// Build generates and validates an evidence pack. It
// refuses anything that is not a reportable CONFIRMED
// decision — evidence packs exist for findings only.
func Build(in Input) (Pack, error) {
	d := in.Decision
	if !d.Reportable || d.Verdict != oracle.Confirmed {
		return Pack{}, fmt.Errorf("evidence pack requires a reportable CONFIRMED decision, got %s (reportable=%v)",
			d.Verdict, d.Reportable)
	}
	if d.MarkerHash == "" {
		return Pack{}, fmt.Errorf("evidence pack requires a canary marker hash (private-value-only proof cannot bind a pack yet)")
	}
	severity := in.Severity
	if severity == "" {
		severity = "high"
	}
	remediation := in.Remediation
	if remediation == "" {
		remediation = DefaultRemediation
	}

	exchanges := []proofcontract.Exchange{
		contractExchange(proofcontract.RoleOwnerBaseline, in.Baseline),
		contractExchange(proofcontract.RoleAccessed, in.First.Exchange),
		contractExchange(proofcontract.RoleReproduction, in.Second.Exchange),
	}
	hosts := map[string]bool{}
	methods := map[string]bool{}
	for _, ex := range exchanges {
		if u, err := url.Parse(ex.URL); err == nil {
			hosts[u.Host] = true
		}
		methods[strings.ToUpper(ex.Method)] = true
	}

	pack := proofcontract.Pack{
		SchemaVersion: proofcontract.SchemaVersion,
		Tool:          proofcontract.Tool{Name: ToolName, Version: ToolVersion},
		Finding: proofcontract.Finding{
			Title:    findingTitle(d),
			Severity: severity,
			OWASP:    "API1:2023",
			CWE:      "CWE-639",
		},
		Identities: proofcontract.Identities{Owner: d.OwnerLabel, AccessedAs: d.AccessedAs},
		Canary:     proofcontract.Canary{MarkerSHA256: d.MarkerHash},
		Exchanges:  exchanges,
		Oracle: proofcontract.Oracle{
			Verdict: proofcontract.VerdictConfirmed,
			Rule:    d.Rule,
			Detail:  d.Reason,
		},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: proofcontract.Safety{
			ScopeHosts:        sortedKeys(hosts),
			Methods:           sortedKeys(methods),
			RedirectsFollowed: false,
			WritesExcluded:    !in.WritesUsed,
		},
		Redaction: proofcontract.Redaction{
			Attested: true,
			Fields:   []string{"authorization", "cookie", "canary_marker"},
		},
		Remediation: remediation,
	}
	if res := proofcontract.Validate(pack); !res.Valid {
		return Pack{}, fmt.Errorf("generated pack fails proof contract: %s", strings.Join(res.Problems, "; "))
	}
	raw, err := json.MarshalIndent(pack, "", "  ")
	if err != nil {
		return Pack{}, err
	}
	return Pack{
		Contract:     pack,
		ContractJSON: append(raw, '\n'),
		Markdown:     markdown(in, pack),
		HTML:         htmlReport(in, pack),
		ReplayScript: replayScript(in),
	}, nil
}

// findingTitle names the proven class: a write/delete
// finding must never be titled as a mere read.
func findingTitle(d oracle.Decision) string {
	verb := "accessed"
	switch d.Class {
	case oracle.ClassObjectDelete:
		verb = "deleted"
	case oracle.ClassObjectWrite:
		verb = "modified"
	case oracle.ClassStateTransition:
		verb = "transitioned state of"
	case oracle.ClassCacheLeak:
		verb = "received a cached copy of"
	}
	return fmt.Sprintf("BOLA: %s %s %s's private object", d.AccessedAs, verb, d.OwnerLabel)
}

func contractExchange(role string, ex models.Exchange) proofcontract.Exchange {
	return proofcontract.Exchange{
		Role:           role,
		Identity:       ex.IdentityLabel,
		Method:         strings.ToUpper(ex.Method),
		URL:            ex.URL,
		Status:         ex.Status,
		RequestSHA256:  hashOf(replay.MaskCanaries(ex.Method + " " + ex.URL + "\n" + ex.RequestBody)),
		ResponseSHA256: hashOf(replay.MaskCanaries(ex.ResponseBody)),
		Redacted:       true,
	}
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func markdown(in Input, pack proofcontract.Pack) string {
	d := in.Decision
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", pack.Finding.Title)
	fmt.Fprintf(&b, "- Severity: %s\n- OWASP: %s\n- CWE: %s\n", pack.Finding.Severity, pack.Finding.OWASP, pack.Finding.CWE)
	fmt.Fprintf(&b, "- Owner identity: %s\n- Accessed as: %s\n", d.OwnerLabel, d.AccessedAs)
	fmt.Fprintf(&b, "- Oracle verdict: %s (rule: %s)\n- Reproductions: %d (second clean run confirmed)\n",
		d.Verdict, d.Rule, d.Reproductions)
	if d.Class != "" {
		fmt.Fprintf(&b, "- Finding class: %s\n", d.Class)
	}
	fmt.Fprintf(&b, "- Canary marker SHA-256: `%s`\n\n", d.MarkerHash)
	b.WriteString("## What happened\n\n")
	fmt.Fprintf(&b, "%s\n\n", d.Reason)
	b.WriteString("## Identity manifest\n\n")
	fmt.Fprintf(&b, "- Owner (victim): %s — credentials redacted, distinct provisioned account\n", d.OwnerLabel)
	fmt.Fprintf(&b, "- Accessed as (attacker): %s — credentials redacted, distinct provisioned account\n", d.AccessedAs)
	b.WriteString("- Unauthenticated control: no credentials sent\n\n")
	b.WriteString("## Comparison matrix\n\n")
	b.WriteString("| Leg | Request | Status | Canary present |\n|---|---|---|---|\n")
	fmt.Fprintf(&b, "| A -> A (owner baseline) | %s %s | %d | yes (planted) |\n",
		strings.ToUpper(in.Baseline.Method), in.Baseline.URL, in.Baseline.Status)
	fmt.Fprintf(&b, "| B -> A (cross-identity, run 1) | %s %s | %d | yes at %s |\n",
		strings.ToUpper(in.First.Exchange.Method), in.First.Exchange.URL, in.First.Exchange.Status, fieldPathOr(d))
	fmt.Fprintf(&b, "| B -> A (cross-identity, run 2) | %s %s | %d | yes |\n",
		strings.ToUpper(in.Second.Exchange.Method), in.Second.Exchange.URL, in.Second.Exchange.Status)
	if in.AccessedBaseline != nil {
		fmt.Fprintf(&b, "| B -> B (accessed-as baseline) | %s %s | %d | no (own object) |\n",
			strings.ToUpper(in.AccessedBaseline.Method), in.AccessedBaseline.URL, in.AccessedBaseline.Status)
	} else {
		b.WriteString("| B -> B (accessed-as baseline) | not captured | - | - |\n")
	}
	if in.NegativeControl != nil {
		fmt.Fprintf(&b, "| Negative control (junk param) | %s %s | %d | no (no reflection) |\n",
			in.NegativeControl.Trace.Method, replay.MaskCanaries(in.NegativeControl.Trace.URL), in.NegativeControl.Exchange.Status)
	}
	if in.Unauthenticated != nil {
		fmt.Fprintf(&b, "| Unauthenticated | %s %s | %d | no (not public) |\n",
			in.Unauthenticated.Trace.Method, replay.MaskCanaries(in.Unauthenticated.Trace.URL), in.Unauthenticated.Exchange.Status)
	}
	b.WriteString("\n## Evidence (redacted)\n\n")
	b.WriteString("| Role | Identity | Request | Status | Response SHA-256 |\n|---|---|---|---|---|\n")
	for _, ex := range pack.Exchanges {
		fmt.Fprintf(&b, "| %s | %s | %s %s | %d | `%s` |\n",
			ex.Role, ex.Identity, ex.Method, ex.URL, ex.Status, ex.ResponseSHA256)
	}
	b.WriteString("\nAuth values and the raw canary marker are never stored in this pack; ")
	b.WriteString("hashes let a reviewer verify captures offline.\n\n")
	b.WriteString("## Reproduce\n\n")
	b.WriteString("Run `replay.sh` with the accessed-as credential in the environment ")
	b.WriteString("(`B0LA_ACCESSED_AS_AUTH`), against the authorised lab target only. ")
	b.WriteString("A vulnerable target returns the owner's object (canary marker present); ")
	b.WriteString("a fixed target returns 403/404 without it.\n\n")
	if in.Write != nil {
		w := in.Write
		b.WriteString("## State verification (write/delete)\n\n")
		fmt.Fprintf(&b, "- Write replayed as %s: %s (canary object only, allow-writes opt-in)\n", d.AccessedAs, w.Method)
		fmt.Fprintf(&b, "- Owner pre-state: status %d, canonical hash `%s`\n", w.PreStatus, w.PreStateHash)
		fmt.Fprintf(&b, "- Owner post-state: status %d, canonical hash `%s`\n", w.PostStatus, w.PostStateHash)
		fmt.Fprintf(&b, "- Cleanup verified: %v — %s\n\n", w.CleanupVerified, w.CleanupDetail)
		if !w.CleanupVerified {
			b.WriteString("**WARNING: cleanup was not verified; the canary object may be left altered in the target environment.**\n\n")
		}
	}
	b.WriteString("## Fix\n\n")
	fmt.Fprintf(&b, "%s\n", pack.Remediation)
	return b.String()
}

func replayScript(in Input) string {
	ex := in.First.Exchange
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# B0LA-HUNT3R evidence replay — authorised lab targets only.\n")
	if in.Write != nil {
		b.WriteString("# WARNING: this replays a state-changing write against the canary\n")
		b.WriteString("# object. Re-plant the canary first and restore/clean up after.\n")
	}
	b.WriteString("# Set B0LA_ACCESSED_AS_AUTH to the accessed-as identity's Authorization header value.\n")
	b.WriteString("set -eu\n")
	b.WriteString(": \"${B0LA_ACCESSED_AS_AUTH:?set B0LA_ACCESSED_AS_AUTH}\"\n")
	fmt.Fprintf(&b, "curl -sS -i -X %s %s \\\n", strings.ToUpper(ex.Method), shellQuote(ex.URL))
	b.WriteString("  -H \"Authorization: $B0LA_ACCESSED_AS_AUTH\"")
	if ex.RequestBody != "" {
		fmt.Fprintf(&b, " \\\n  --data %s", shellQuote(replay.MaskCanaries(ex.RequestBody)))
	}
	b.WriteString("\n")
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fieldPathOr(d oracle.Decision) string {
	if d.FieldPath != "" {
		return d.FieldPath
	}
	return "response body"
}
