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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// ToolName stamps generated packs. ToolVersion is a var
// (2026-12-24) so a release build stamps its real
// version instead of the constant every pack used to
// carry: go build -ldflags "-X
// github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence.ToolVersion=1.0.0"
// The default stays the pre-release 0.1.0; an unstamped
// dev build must not claim a release it is not.
const ToolName = "b0la-hunt3r"

var ToolVersion = "0.1.0"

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
	// BaselineBodyCount is how many accessed-as baseline
	// response bodies the oracle judged against (nil =
	// caller did not record it). Zero is recorded in the
	// pack as a caveat: without the accessed-as baseline
	// the shared-object downgrade could not fire, so
	// shared-by-design access was not ruled out by that
	// control (crAPI community post, 2026-12-16).
	BaselineBodyCount *int
	// Write carries state-verification evidence for
	// write/delete findings. Optional; when set, the
	// Markdown gains pre/post state hashes, the write
	// trace summary, verdict class and cleanup result.
	Write *WriteEvidence
	// PrivateValue binds a private-value-only proof
	// (oracle rule owner_private_value_match) when the
	// decision carries no marker hash: the pack binds
	// SHA-256 of the value, and the raw value is masked
	// in every artefact. Optional when the decision
	// already carries the hash (oracle.Judge sets
	// MarkerHash to the value hash); when both are
	// supplied they must agree.
	PrivateValue *PrivateValueEvidence
	// Reproductions is the actual confirmed run count
	// when the caller ran more than the decision
	// records. Zero means "use Decision.Reproductions"
	// (itself at least the honest minimum of 2). A
	// supplied count below the decision's is refused:
	// the pack must not understate the run history.
	Reproductions int
	// RunTimestamps optionally records when each
	// confirmed run happened (one per run, in order).
	// When supplied the count must equal the final
	// reproduction count exactly and no run may
	// postdate GeneratedAt; the pack records them as
	// reproduction.run_timestamps (2026-12-24).
	RunTimestamps []time.Time
	// GeneratedAt stamps the pack (schema v2
	// generated_at). Zero means now (UTC); inject a
	// fixed time for deterministic packs/tests.
	GeneratedAt time.Time
	// Function carries vertical (BFLA) evidence from
	// internal/bfla: admin baseline vs low-privilege
	// replay vs unauthenticated control. When set, the
	// pack is mapped to OWASP API5:2023 / CWE-863 with
	// function-level remediation, and the comparison
	// matrix lists every leg the probe ran.
	Function *FunctionEvidence
}

// PrivateValueEvidence is an owner private value that
// proved a read BOLA. Value is raw proof material held
// in memory only: Build hashes it into the pack binding
// and masks it (and its encoded forms) in every
// artefact, exactly like FunctionEvidence.RedactValues.
type PrivateValueEvidence struct {
	Field string // owner field the value came from
	Value string // raw value; never emitted
}

// FunctionEvidence is the vertical-access record of a
// BFLA finding. ProofHash is the SHA-256 of the proof
// value (canary marker, private value, or state-effect
// value); the raw value never enters the pack.
// RedactValues are raw proof values held in memory only
// so every emitted artefact can mask them wherever a
// URL, body or trace might carry them.
type FunctionEvidence struct {
	AdminLabel string
	LowLabel   string
	ProofKind  string // canary_marker | private_value | state_change
	ProofHash  string
	// ProofField names the field a private_value proof
	// came from, when known (schema v2 proof.field).
	ProofField string
	Legs       []FunctionLeg
	// CleanupApplicable is true when the probe changed
	// state and a restore/cleanup leg was expected.
	CleanupApplicable bool
	CleanupVerified   bool
	CleanupDetail     string
	RedactValues      []string
}

// FunctionLeg is one leg of the vertical comparison
// matrix. Trace is a pre-redacted trace summary (auth
// masked, proof values masked); Build masks canary
// markers and RedactValues again before emitting it.
type FunctionLeg struct {
	Name         string
	Identity     string
	Method       string
	URL          string
	Status       int
	ProofPresent string // "yes" | "no" | "-"
	Trace        string
}

// DefaultFunctionRemediation is the fix recommendation
// carried by every BFLA pack unless overridden.
const DefaultFunctionRemediation = "Enforce function-level authorization on every privileged " +
	"endpoint: check the caller's role/permission (taken from the verified session, never " +
	"from the request) before the handler runs, deny by default, and apply the same check " +
	"to every method on the route (a guarded GET with an unguarded DELETE is still broken). " +
	"Hide privileged routes from low-privilege clients as defence in depth, but never as " +
	"the control itself, and add a regression test per privileged function: admin succeeds, " +
	"low-privilege identity and unauthenticated caller must both be refused."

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
	if d.Reproductions < 2 {
		return Pack{}, fmt.Errorf(
			"evidence pack requires a second confirmed reproduction, got %d", d.Reproductions)
	}
	proof, err := proofBinding(in)
	if err != nil {
		return Pack{}, err
	}
	proofHash := proof.ValueSHA256
	runs := d.Reproductions
	if in.Reproductions != 0 {
		if in.Reproductions < d.Reproductions {
			return Pack{}, fmt.Errorf(
				"evidence pack: supplied reproduction count %d understates the decision's %d confirmed runs",
				in.Reproductions, d.Reproductions)
		}
		runs = in.Reproductions
	}
	if in.BaselineBodyCount != nil && *in.BaselineBodyCount < 0 {
		// A negative count rendered as "judged against:
		// -5 (shared-object downgrade armed)" — the caveat
		// for an unarmed control inverted into an armed
		// claim (lane M 2026-12-25).
		return Pack{}, fmt.Errorf(
			"evidence pack: baseline body count must not be negative, got %d",
			*in.BaselineBodyCount)
	}
	if err := validateControlIdentities(in); err != nil {
		return Pack{}, err
	}
	generatedRaw := in.GeneratedAt
	if generatedRaw.IsZero() {
		generatedRaw = time.Now()
	} else if generatedRaw.After(time.Now().Add(2 * time.Minute)) {
		// generated_at is the generating tool's own
		// stamp: a supplied future time is a false
		// attestation no later check can catch offline
		// (Validate deliberately never reads the wall
		// clock), and run timestamps checked against it
		// inherit the fiction. Two minutes of skew for
		// an injected near-now clock.
		return Pack{}, fmt.Errorf(
			"evidence pack: generated_at %s is in the future",
			generatedRaw.UTC().Truncate(time.Second).Format(time.RFC3339))
	}
	generatedRaw = generatedRaw.UTC()
	generatedAt := generatedRaw.Truncate(time.Second)
	var runStamps []string
	if len(in.RunTimestamps) > 0 {
		if len(in.RunTimestamps) != runs {
			return Pack{}, fmt.Errorf(
				"evidence pack: %d run timestamps supplied for %d confirmed runs; timestamp every run or none",
				len(in.RunTimestamps), runs)
		}
		for i, raw := range in.RunTimestamps {
			// Order and generation comparisons use the
			// raw times, never the second-truncated
			// spellings: truncation would collapse a
			// genuinely out-of-order pair inside one
			// second (10:00:00.9 then 10:00:00.1) into
			// equal, apparently in-order stamps, and
			// likewise hide a run that postdates
			// generation within the same second.
			ts := raw.UTC()
			if ts.IsZero() {
				return Pack{}, fmt.Errorf("evidence pack: run timestamp %d is zero", i)
			}
			if i > 0 && ts.Before(in.RunTimestamps[i-1].UTC()) {
				return Pack{}, fmt.Errorf("evidence pack: run timestamps out of order at %d", i)
			}
			if ts.After(generatedRaw) {
				return Pack{}, fmt.Errorf("evidence pack: run timestamp %d is after pack generation time", i)
			}
			runStamps = append(runStamps,
				ts.Truncate(time.Second).Format(time.RFC3339))
		}
	}
	if in.Function != nil && d.Class != oracle.ClassFunctionLevel {
		// Function detail on an object-level decision would
		// ship a contradictory title/mapping pair; refuse
		// rather than mislabel the finding class.
		return Pack{}, fmt.Errorf("evidence pack: function evidence requires a function_level decision, got class %q", d.Class)
	}
	switch d.Class {
	case oracle.ClassObjectWrite, oracle.ClassObjectDelete,
		oracle.ClassStateTransition:
		// The title names a destructive verb (lane H
		// 2027-01-01): it must be backed by write
		// evidence or a state-changing recorded leg,
		// or the pack attests a delete/modify its own
		// exchanges never showed (plain GET legs
		// built a valid "bob deleted ..." pack).
		if in.Write == nil &&
			(!legExchangeStateChanging(in.First.Exchange) ||
				!legExchangeStateChanging(in.Second.Exchange)) {
			return Pack{}, fmt.Errorf(
				"evidence pack: %s decision requires write evidence or a state-changing recorded leg, got %s/%s legs with no write section",
				d.Class, in.First.Exchange.Method, in.Second.Exchange.Method)
		}
	}
	// A function-level decision is BFLA even when the
	// caller supplied no Function detail block.
	isFunction := in.Function != nil || d.Class == oracle.ClassFunctionLevel
	values := redactValuesFor(in)
	severity := in.Severity
	if severity == "" {
		severity = "high"
	}
	// Canonical spelling in the pack (wave3 lane C):
	// "CRITICAL" / " high " passed validation (which
	// folds case/space) but shipped non-canonical, so
	// exact-match consumers read a different severity
	// than the contract accepted.
	severity = strings.ToLower(strings.TrimSpace(redactValues(severity, values)))
	remediation := in.Remediation
	if remediation == "" {
		remediation = DefaultRemediation
		if isFunction {
			remediation = DefaultFunctionRemediation
		}
	}
	remediation = redactValues(remediation, values)
	owasp, cwe := "API1:2023", "CWE-639"
	if isFunction {
		owasp, cwe = "API5:2023", "CWE-863"
	}

	exchanges := []proofcontract.Exchange{
		contractExchange(proofcontract.RoleOwnerBaseline, in.Baseline),
		contractExchange(proofcontract.RoleAccessed, in.First.Exchange),
		contractExchange(proofcontract.RoleReproduction, in.Second.Exchange),
	}
	for i := range exchanges {
		exchanges[i].Identity = redactValues(exchanges[i].Identity, values)
		exchanges[i].URL = redactValues(exchanges[i].URL, values)
		exchanges[i].Method = strings.ToUpper(redactValues(exchanges[i].Method, values))
	}
	hosts := map[string]bool{}
	methods := map[string]bool{}
	writesUsed := in.WritesUsed
	if in.Write != nil {
		// A write record is state-changing evidence even
		// if the recorded exchanges are reads: the pack
		// must admit the method and never attest
		// writes_excluded beside it.
		writesUsed = true
		if m := strings.ToUpper(redactValues(in.Write.Method, values)); m != "" {
			methods[m] = true
		}
	}
	for _, ex := range exchanges {
		if u, err := url.Parse(ex.URL); err == nil {
			hosts[u.Host] = true
		}
		methods[strings.ToUpper(ex.Method)] = true
		switch strings.ToUpper(strings.TrimSpace(ex.Method)) {
		case "POST", "PUT", "PATCH", "DELETE":
			// Derived, not trusted from the caller: a
			// pack carrying a DELETE must never attest
			// writes_excluded.
			writesUsed = true
		}
	}
	// The whole recorded leg is judged, not just its
	// method spelling (review 2026-12-29): a write/delete
	// class over plain GET, a GET _method tunnel, a GET
	// GraphQL mutation, a custom verb (PURGE), or a
	// state-changing control/function leg attested
	// writes_excluded beside a replay script warning it
	// replays a state-changing write. Same judge the
	// replay builder uses, over every recorded leg.
	switch d.Class {
	case oracle.ClassObjectWrite, oracle.ClassObjectDelete,
		oracle.ClassStateTransition:
		writesUsed = true
	}
	recorded := []models.Exchange{
		in.Baseline, in.First.Exchange, in.Second.Exchange,
	}
	if in.AccessedBaseline != nil {
		recorded = append(recorded, *in.AccessedBaseline)
	}
	for _, ctl := range []*replay.Result{
		in.NegativeControl, in.Unauthenticated,
	} {
		if ctl != nil {
			recorded = append(recorded, ctl.Exchange)
		}
	}
	for _, ex := range recorded {
		if legExchangeStateChanging(ex) {
			writesUsed = true
		}
	}
	if f := in.Function; f != nil {
		if f.CleanupApplicable ||
			strings.TrimSpace(f.ProofKind) ==
				proofcontract.ProofKindStateChange {
			writesUsed = true
		}
		for _, leg := range f.Legs {
			if legExchangeStateChanging(models.Exchange{
				Method: leg.Method, URL: leg.URL,
			}) {
				writesUsed = true
			}
		}
	}

	pack := proofcontract.Pack{
		SchemaVersion: proofcontract.SchemaVersion,
		GeneratedAt:   generatedAt.Format(time.RFC3339),
		Tool:          proofcontract.Tool{Name: ToolName, Version: ToolVersion},
		Finding: proofcontract.Finding{
			Title:    redactValues(findingTitle(d), values),
			Severity: severity,
			OWASP:    owasp,
			CWE:      cwe,
		},
		Identities: proofcontract.Identities{Owner: redactValues(d.OwnerLabel, values), AccessedAs: redactValues(d.AccessedAs, values)},
		Canary:     proofcontract.Canary{MarkerSHA256: proofHash},
		Proof:      proof,
		Exchanges:  exchanges,
		Oracle: proofcontract.Oracle{
			Verdict: proofcontract.VerdictConfirmed,
			Rule:    redactValues(d.Rule, values),
			Detail:  redactValues(d.Reason, values),
		},
		Reproduction: proofcontract.Reproduction{Runs: runs, SecondRunConfirmed: true, RunTimestamps: runStamps},
		Safety: proofcontract.Safety{
			ScopeHosts:        sortedKeys(hosts),
			Methods:           sortedKeys(methods),
			RedirectsFollowed: false,
			WritesExcluded:    !writesUsed,
		},
		Redaction: proofcontract.Redaction{
			Attested: true,
			Fields:   []string{"authorization", "cookie", "canary_marker"},
		},
		Remediation: remediation,
	}
	if in.Write != nil {
		w := in.Write
		pack.Write = &proofcontract.Write{
			Method:          strings.ToUpper(redactValues(w.Method, values)),
			PreStateSHA256:  w.PreStateHash,
			PostStateSHA256: w.PostStateHash,
			PreStatus:       w.PreStatus,
			PostStatus:      w.PostStatus,
			CleanupVerified: w.CleanupVerified,
			CleanupDetail:   redactValues(w.CleanupDetail, values),
		}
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

// validateControlIdentities binds the optional matrix
// legs to the identities the report claims for them
// (lane M 2026-12-25). The Markdown/HTML matrix asserts
// "B -> B (own object)", "negative control: no
// reflection" and "unauthenticated: not public"
// unconditionally, and the identity manifest asserts no
// credentials were sent on the control — so a leg
// recorded as a different identity (the owner's own
// fetch filed as the accessed-as baseline, an
// authenticated leg filed as the unauthenticated
// control) shipped those claims over evidence that
// proves no such thing. A leg with no identity label
// keeps the legacy acceptance (older captures did not
// label controls); a labelled leg must be the identity
// it is filed as. Function labels likewise must be the
// decision's identities, and a verified cleanup must
// say what was checked (parity with the write record's
// contract rule).
func validateControlIdentities(in Input) error {
	d := in.Decision
	same := func(label, want string) bool {
		// Folded exactly as the proof contract folds
		// identity labels (lane F 2026-12-31): a
		// fullwidth/lookalike spelling of the filed
		// identity is that identity, and a folded
		// spelling of the other identity still is not.
		folded := proofcontract.FoldIdentityLabel(label)
		return folded != "" && folded == proofcontract.FoldIdentityLabel(want)
	}
	if in.AccessedBaseline != nil {
		if label := in.AccessedBaseline.IdentityLabel; strings.TrimSpace(label) != "" &&
			!same(label, d.AccessedAs) {
			return fmt.Errorf(
				"evidence pack: accessed-as baseline was recorded as a different identity than the accessed-as identity; it cannot be filed as B -> B")
		}
	}
	if in.NegativeControl != nil {
		for _, label := range []string{in.NegativeControl.Exchange.IdentityLabel, in.NegativeControl.AccessedAs} {
			if strings.TrimSpace(label) != "" && !same(label, d.AccessedAs) {
				return fmt.Errorf(
					"evidence pack: negative control was recorded as a different identity than the accessed-as identity; its no-reflection claim does not bind")
			}
		}
	}
	if in.Unauthenticated != nil {
		for _, label := range []string{in.Unauthenticated.Exchange.IdentityLabel, in.Unauthenticated.AccessedAs} {
			if !unauthenticatedLabel(label) {
				return fmt.Errorf(
					"evidence pack: unauthenticated control was recorded as an authenticated identity; its not-public claim does not bind")
			}
		}
	}
	if f := in.Function; f != nil {
		if strings.TrimSpace(f.AdminLabel) != "" && !same(f.AdminLabel, d.OwnerLabel) {
			return fmt.Errorf(
				"evidence pack: function admin label does not match the decision owner identity")
		}
		if strings.TrimSpace(f.LowLabel) != "" && !same(f.LowLabel, d.AccessedAs) {
			return fmt.Errorf(
				"evidence pack: function low-privilege label does not match the decision accessed-as identity")
		}
		if f.CleanupVerified && strings.TrimSpace(f.CleanupDetail) == "" {
			return fmt.Errorf(
				"evidence pack: function cleanup_detail is required when cleanup is verified")
		}
	}
	return nil
}

// findingTitle names the proven class: a write/delete
// finding must never be titled as a mere read.
func findingTitle(d oracle.Decision) string {
	if d.Class == oracle.ClassFunctionLevel {
		return fmt.Sprintf("BFLA: %s (low-privilege) achieved a privileged function reserved for %s",
			d.AccessedAs, d.OwnerLabel)
	}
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
		Role:     role,
		Identity: ex.IdentityLabel,
		// Raw here: Build redacts proof values before
		// upper-casing, so a value riding in the method
		// cannot survive in transformed case.
		Method:         ex.Method,
		URL:            scrubEvidenceURL(ex.URL),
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

// packIntegrityNote is the honesty label every rendered
// pack report carries (2026-12-24, parity with the SARIF
// packAuthenticity property and the client-report label):
// the report is written inside the pack before any
// signing, so it can never claim the pack is signed or
// authenticated.
const packIntegrityNote = "This pack is unsigned by default. " +
	"`manifest.json` gives hash-chain integrity of the pack files only; " +
	"check it with `verify-pack <pack-dir>`. Authenticity requires the " +
	"optional detached Ed25519 signature (`verify-pack --sign`, verified " +
	"with `--signature` under a public key obtained out of band); a " +
	"signature file beside the pack is not verified by this report, and " +
	"pack authenticity is not verified by this report itself. Exchange " +
	"hashes attest the recorded captures for offline comparison; they do " +
	"not by themselves prove what the target returned."

// mdRunTimestamps renders reproduction.run_timestamps with
// their attestation label, or "" when not recorded.
func mdRunTimestamps(in Input, pack proofcontract.Pack) string {
	stamps := pack.Reproduction.RunTimestamps
	if len(stamps) == 0 {
		return ""
	}
	redacted := make([]string, len(stamps))
	for i, ts := range stamps {
		redacted[i] = mdRedacted(in, ts)
	}
	return "- Run timestamps: " + strings.Join(redacted, ", ") +
		" (generating tool's attestation inside the pack, not independently verified)\n"
}

func markdown(in Input, pack proofcontract.Pack) string {
	if in.Function != nil {
		return functionMarkdown(in, pack)
	}
	d := in.Decision
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", mdRedacted(in, pack.Finding.Title))
	fmt.Fprintf(&b, "- Severity: %s\n- OWASP: %s\n- CWE: %s\n",
		mdRedacted(in, pack.Finding.Severity), mdRedacted(in, pack.Finding.OWASP), mdRedacted(in, pack.Finding.CWE))
	fmt.Fprintf(&b, "- Owner identity: %s\n- Accessed as: %s\n", mdRedacted(in, d.OwnerLabel), mdRedacted(in, d.AccessedAs))
	fmt.Fprintf(&b, "- Oracle verdict: %s (rule: %s)\n- Reproductions: %d (second clean run confirmed)\n",
		mdRedacted(in, string(d.Verdict)), mdRedacted(in, d.Rule), pack.Reproduction.Runs)
	if pack.GeneratedAt != "" {
		fmt.Fprintf(&b, "- Generated at: %s (generating tool's attestation, not independently verified)\n", mdRedacted(in, pack.GeneratedAt))
	}
	b.WriteString(mdRunTimestamps(in, pack))
	if d.Class != "" {
		fmt.Fprintf(&b, "- Finding class: %s\n", mdRedacted(in, string(d.Class)))
	}
	if pack.Proof != nil && pack.Proof.Kind == proofcontract.ProofKindPrivateValue {
		fmt.Fprintf(&b, "- Private-value proof SHA-256: `%s` (owner field: %s; raw value never stored)\n\n",
			mdRedacted(in, pack.Proof.ValueSHA256), mdRedacted(in, pack.Proof.Field))
	} else {
		fmt.Fprintf(&b, "- Canary marker SHA-256: `%s`\n\n", mdRedacted(in, pack.ProofValueSHA256()))
	}
	b.WriteString("## What happened\n\n")
	fmt.Fprintf(&b, "%s\n\n", mdRedacted(in, d.Reason))
	b.WriteString("## Identity manifest\n\n")
	fmt.Fprintf(&b, "- Owner (victim): %s — credentials redacted, distinct provisioned account\n", mdRedacted(in, d.OwnerLabel))
	fmt.Fprintf(&b, "- Accessed as (attacker): %s — credentials redacted, distinct provisioned account\n", mdRedacted(in, d.AccessedAs))
	b.WriteString("- Unauthenticated control: no credentials sent\n\n")
	proofCol, baselineProof := "Canary present", "yes (planted)"
	if pack.Proof != nil && pack.Proof.Kind == proofcontract.ProofKindPrivateValue {
		proofCol, baselineProof = "Private value present", "yes (owner's own value)"
	}
	b.WriteString("## Comparison matrix\n\n")
	fmt.Fprintf(&b, "| Leg | Request | Status | %s |\n|---|---|---|---|\n", proofCol)
	fmt.Fprintf(&b, "| A -> A (owner baseline) | %s %s | %d | %s |\n",
		mdText(upperRedacted(in, in.Baseline.Method)), mdRedacted(in, scrubEvidenceURL(redactValues(in.Baseline.URL, redactValuesFor(in)))), in.Baseline.Status, baselineProof)
	fmt.Fprintf(&b, "| B -> A (cross-identity, run 1) | %s %s | %d | yes at %s |\n",
		mdText(upperRedacted(in, in.First.Exchange.Method)), mdRedacted(in, scrubEvidenceURL(redactValues(in.First.Exchange.URL, redactValuesFor(in)))), in.First.Exchange.Status, mdRedacted(in, fieldPathOr(d)))
	fmt.Fprintf(&b, "| B -> A (cross-identity, run 2) | %s %s | %d | yes |\n",
		mdText(upperRedacted(in, in.Second.Exchange.Method)), mdRedacted(in, scrubEvidenceURL(redactValues(in.Second.Exchange.URL, redactValuesFor(in)))), in.Second.Exchange.Status)
	if in.AccessedBaseline != nil {
		fmt.Fprintf(&b, "| B -> B (accessed-as baseline) | %s %s | %d | no (own object) |\n",
			mdText(upperRedacted(in, in.AccessedBaseline.Method)), mdRedacted(in, scrubEvidenceURL(redactValues(in.AccessedBaseline.URL, redactValuesFor(in)))), in.AccessedBaseline.Status)
	} else {
		b.WriteString("| B -> B (accessed-as baseline) | not captured | - | - |\n")
	}
	if in.NegativeControl != nil {
		fmt.Fprintf(&b, "| Negative control (junk param) | %s %s | %d | no (no reflection) |\n",
			mdRedacted(in, in.NegativeControl.Trace.Method), mdRedacted(in, scrubEvidenceURL(redactValues(in.NegativeControl.Trace.URL, redactValuesFor(in)))), in.NegativeControl.Exchange.Status)
	}
	if in.Unauthenticated != nil {
		fmt.Fprintf(&b, "| Unauthenticated | %s %s | %d | no (not public) |\n",
			mdRedacted(in, in.Unauthenticated.Trace.Method), mdRedacted(in, scrubEvidenceURL(redactValues(in.Unauthenticated.Trace.URL, redactValuesFor(in)))), in.Unauthenticated.Exchange.Status)
	}
	if in.BaselineBodyCount != nil {
		if *in.BaselineBodyCount == 0 {
			fmt.Fprintf(&b, "\n**Caveat: no accessed-as baseline bodies were judged against (0), so shared-by-design access was not ruled out by the baseline control. Record %s's own traffic (feeds/lists included) and re-run with --baseline-export before reporting.**\n", mdRedacted(in, d.AccessedAs))
		} else {
			fmt.Fprintf(&b, "\nAccessed-as baseline bodies judged against: %d (shared-object downgrade armed).\n", *in.BaselineBodyCount)
		}
	}
	b.WriteString("\n## Evidence (redacted)\n\n")
	b.WriteString("| Role | Identity | Request | Status | Response SHA-256 |\n|---|---|---|---|---|\n")
	for _, ex := range pack.Exchanges {
		fmt.Fprintf(&b, "| %s | %s | %s %s | %d | `%s` |\n",
			mdRedacted(in, ex.Role), mdRedacted(in, ex.Identity), mdRedacted(in, ex.Method), mdRedacted(in, ex.URL), ex.Status, mdRedacted(in, ex.ResponseSHA256))
	}
	b.WriteString("\nAuth values and the raw canary marker are never stored in this pack; ")
	b.WriteString("hashes bind the recorded captures for offline comparison (attest, not prove).\n\n")
	b.WriteString("## Reproduce\n\n")
	b.WriteString("Run `replay.sh` with the accessed-as credential in the environment ")
	b.WriteString("(`B0LA_ACCESSED_AS_AUTH`; optionally `B0LA_OWNER_AUTH` for the owner-baseline leg), ")
	b.WriteString("against the authorised lab target only. It replays every captured read-only leg ")
	b.WriteString("(owner baseline, both cross-identity runs, unauthenticated control); ")
	b.WriteString("for a state-changing finding only one accessed leg auto-runs. ")
	switch d.Class {
	case oracle.ClassObjectDelete:
		b.WriteString("WARNING: this replays a state-changing delete against the canary ")
		b.WriteString("object — re-plant it first and restore/clean up after. A vulnerable ")
		b.WriteString("target deletes the owner's object; a fixed target refuses ")
		b.WriteString("(403/404) and the owner's object remains.\n\n")
	case oracle.ClassObjectWrite, oracle.ClassStateTransition:
		b.WriteString("WARNING: this replays a state-changing write against the canary ")
		b.WriteString("object — restore/clean up after. A vulnerable target alters the ")
		b.WriteString("owner's object; a fixed target refuses (403/404) and the owner's ")
		b.WriteString("object is unchanged.\n\n")
	case oracle.ClassFunctionLevel:
		b.WriteString("A vulnerable target serves the privileged function to the ")
		b.WriteString("low-privilege identity; a fixed target refuses it (401/403/404).\n\n")
	default:
		b.WriteString("A vulnerable target returns the owner's object (canary marker present); ")
		b.WriteString("a fixed target returns 403/404 without it.\n\n")
	}
	if in.Write != nil {
		w := in.Write
		b.WriteString("## State verification (write/delete)\n\n")
		fmt.Fprintf(&b, "- Write replayed as %s: %s (canary object only, allow-writes opt-in)\n", mdRedacted(in, d.AccessedAs), mdRedacted(in, w.Method))
		fmt.Fprintf(&b, "- Owner pre-state: status %d, canonical hash `%s`\n", w.PreStatus, mdRedacted(in, w.PreStateHash))
		fmt.Fprintf(&b, "- Owner post-state: status %d, canonical hash `%s`\n", w.PostStatus, mdRedacted(in, w.PostStateHash))
		fmt.Fprintf(&b, "- Cleanup verified: %v — %s\n\n", w.CleanupVerified, mdRedacted(in, w.CleanupDetail))
		if !w.CleanupVerified {
			b.WriteString("**WARNING: cleanup was not verified; the canary object may be left altered in the target environment.**\n\n")
		}
	}
	b.WriteString("## Pack integrity\n\n")
	b.WriteString(packIntegrityNote + "\n\n")
	b.WriteString("## Fix\n\n")
	fmt.Fprintf(&b, "%s\n", mdRemediation(in, pack.Remediation))
	return b.String()
}

func replayScript(in Input) string {
	if in.Function != nil {
		return functionReplayScript(in)
	}
	// Multi-leg since 2026-12-24 (Week 4 audit gap 2):
	// owner baseline, both cross-identity runs and the
	// unauthenticated control, with state-changing legs
	// never auto-repeated. See replay_multileg_20261224.go.
	return multiLegReplayScript(in)
}

// stateChangingReplay reports whether replaying the first
// exchange can change state — derived from the finding
// class, write evidence/opt-in and the recorded method,
// never trusted from WritesUsed alone. A GraphQL delete
// (POST mutation, class object_delete) and a bare DELETE
// without write evidence both warn.
func stateChangingReplay(in Input) bool {
	if in.Write != nil || in.WritesUsed {
		return true
	}
	switch in.Decision.Class {
	case oracle.ClassObjectWrite, oracle.ClassObjectDelete, oracle.ClassStateTransition:
		return true
	}
	// The whole first exchange is judged, not just its
	// method: a POST GraphQL mutation classed as a read,
	// a _method tunnel, or any non-safe verb replays a
	// state change and must warn as one (lane E review).
	return legExchangeStateChanging(in.First.Exchange)
}

// shellMethod renders a recorded method for the replay
// script: only a shell-inert method ([A-Z0-9_-]) stays
// bare (readable scripts); anything else — including
// RFC token characters that are shell operators such as
// | & ` ' $ * — is shell-quoted data, never shell syntax.
func shellMethod(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	for i := 0; i < len(m); i++ {
		c := m[i]
		ok := 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_'
		if !ok {
			return shellQuote(m)
		}
	}
	if m == "" {
		return shellQuote(m)
	}
	return m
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

// redactValuesFor returns the raw proof values Build
// must mask in every artefact (nil for object-level
// packs, where only canary markers are masked).
func redactValuesFor(in Input) []string {
	var values []string
	if in.Function != nil {
		values = append(values, in.Function.RedactValues...)
	}
	if in.PrivateValue != nil && in.PrivateValue.Value != "" {
		values = append(values, in.PrivateValue.Value)
	}
	return values
}

// proofBinding derives the schema-v2 proof section: what
// the binding hash is a hash of, and the hash itself.
// The raw proof value never leaves this function.
//
// Object-level private-value proof (gap 3 of the Week 4
// audit) binds exactly like BFLA's Function.ProofHash:
// SHA-256 of the proof value, labelled private_value
// with its field, instead of erroring for want of a
// canary marker. When the caller supplies the raw value
// it must be distinctive (the oracle's minimum length)
// and must agree with any hash the decision already
// carries; a mismatch is refused, never silently
// re-bound to a different value.
func proofBinding(in Input) (*proofcontract.Proof, error) {
	d := in.Decision
	values := redactValuesFor(in)
	if in.Function != nil {
		kind := strings.TrimSpace(in.Function.ProofKind)
		if kind == "" {
			kind = proofcontract.ProofKindCanaryMarker
		}
		switch kind {
		case proofcontract.ProofKindCanaryMarker,
			proofcontract.ProofKindPrivateValue,
			proofcontract.ProofKindStateChange:
		default:
			// Never echo the supplied kind: it may carry
			// the raw proof value (hardening 2026-12-19).
			return nil, fmt.Errorf("evidence pack: function proof kind must be canary_marker|private_value|state_change")
		}
		hash := in.Function.ProofHash
		if hash == "" {
			hash = d.MarkerHash
		}
		if in.PrivateValue != nil {
			// Raw value supplied beside function evidence:
			// bind by its hash (agreement required), never
			// silently ignore supplied proof material.
			value := strings.TrimSpace(in.PrivateValue.Value)
			if len(value) < oracle.MinPrivateValueLen {
				return nil, fmt.Errorf(
					"evidence pack: private proof value is shorter than the %d-char distinctiveness minimum",
					oracle.MinPrivateValueLen)
			}
			if hash != "" && hash != hashOf(value) {
				return nil, fmt.Errorf("evidence pack: supplied private value does not hash to the function proof hash; refusing to re-bind")
			}
			hash = hashOf(value)
			if kind == proofcontract.ProofKindPrivateValue &&
				strings.TrimSpace(in.Function.ProofField) == "" {
				in.Function.ProofField = in.PrivateValue.Field
			}
		}
		if hash == "" {
			return nil, fmt.Errorf("evidence pack requires a proof value hash (canary marker, private value or state-change value)")
		}
		field := ""
		if kind == proofcontract.ProofKindPrivateValue {
			field = strings.TrimSpace(in.Function.ProofField)
			if field == "" {
				field = strings.TrimSpace(d.Field)
			}
			field = redactValues(field, values)
		}
		return &proofcontract.Proof{Kind: kind, Field: field, ValueSHA256: hash}, nil
	}

	isPrivate := d.Rule == oracle.RulePrivateValue || in.PrivateValue != nil
	if !isPrivate {
		if d.MarkerHash == "" {
			return nil, fmt.Errorf("evidence pack requires a canary marker hash or a private-value proof to bind")
		}
		return &proofcontract.Proof{
			Kind:        proofcontract.ProofKindCanaryMarker,
			ValueSHA256: d.MarkerHash,
		}, nil
	}
	if d.Rule == oracle.RuleCanaryMarker {
		return nil, fmt.Errorf("evidence pack: private-value proof supplied for a canary-marker decision; refusing to mislabel the binding")
	}
	field := strings.TrimSpace(d.Field)
	hash := d.MarkerHash
	if in.PrivateValue != nil {
		value := strings.TrimSpace(in.PrivateValue.Value)
		if len(value) < oracle.MinPrivateValueLen {
			return nil, fmt.Errorf(
				"evidence pack: private proof value is shorter than the %d-char distinctiveness minimum; its hash would be brute-forceable and the match proves little",
				oracle.MinPrivateValueLen)
		}
		if supplied := strings.TrimSpace(in.PrivateValue.Field); supplied != "" {
			if field != "" && field != supplied {
				return nil, fmt.Errorf("evidence pack: private-value field %q disagrees with the decision field %q",
					redactValues(supplied, values), redactValues(field, values))
			}
			field = supplied
		}
		valueHash := hashOf(value)
		if hash != "" && hash != valueHash {
			return nil, fmt.Errorf("evidence pack: supplied private value does not hash to the decision's proof hash; refusing to re-bind")
		}
		hash = valueHash
	}
	if field == "" {
		return nil, fmt.Errorf("evidence pack: private-value proof must name the owner field it came from")
	}
	if hash == "" {
		return nil, fmt.Errorf("evidence pack requires a private-value proof hash or the raw value to hash")
	}
	return &proofcontract.Proof{
		Kind:        proofcontract.ProofKindPrivateValue,
		Field:       redactValues(field, values),
		ValueSHA256: hash,
	}, nil
}

// mdRedacted renders a dynamic value for Markdown with
// proof values masked first, then Markdown escaping.
func mdRedacted(in Input, s string) string {
	return mdText(redactValues(s, redactValuesFor(in)))
}

// upperRedacted redacts before upper-casing so a proof
// value riding in a method cannot survive transformed.
func upperRedacted(in Input, s string) string {
	return strings.ToUpper(redactValues(s, redactValuesFor(in)))
}

// redactValues masks canary markers and every raw proof
// value in s. Proof values are replaced by their hash
// form so a reviewer can still correlate legs. Encoded
// forms (query/path escaping, percent-encoded punctuation)
// are masked too, and credential-shaped text (auth
// headers, bearer tokens, sensitive JSON/form fields)
// is scrubbed wherever it rides.
func redactValues(s string, values []string) string {
	s = replay.MaskCanaries(s)
	for _, v := range values {
		if v == "" {
			continue
		}
		replacement := "proof-sha256:" + hashOf(v)
		for _, form := range encodedForms(v) {
			s = strings.ReplaceAll(s, form, replacement)
		}
		s = maskDisguisedValue(s, v, replacement)
	}
	return scrubCredentialText(s)
}

// encodedForms returns v plus the encodings it may carry
// inside a URL or form body, and the whole-value echoes
// a trace or reason may quote (review 2026-12-26:
// base64 and hex spellings of the private proof value
// leaked into every artefact).
func encodedForms(v string) []string {
	forms := []string{v, url.QueryEscape(v), url.PathEscape(v),
		base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawStdEncoding.EncodeToString([]byte(v)),
		base64.URLEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)),
		hex.EncodeToString([]byte(v)),
		strings.ToUpper(hex.EncodeToString([]byte(v))),
	}
	var upper, lower strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' {
			upper.WriteByte(c)
			lower.WriteByte(c)
		} else {
			fmt.Fprintf(&upper, "%%%02X", c)
			fmt.Fprintf(&lower, "%%%02x", c)
		}
	}
	forms = append(forms, upper.String(), lower.String())
	seen := map[string]bool{}
	out := forms[:0]
	for _, f := range forms {
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// maskDisguisedValue masks v in s under the spellings a
// reader (or a renderer) folds back to v: case changes,
// fullwidth/lookalike letters, invisible splits
// (zero-width, variation selector, combining marks),
// and character escapes (HTML entities, \uXXXX, \xXX,
// percent-encoding). Review 2026-12-26: each of those
// spellings of the private proof value leaked into the
// artefacts, because encodedForms only knew whole-value
// encodings. The scan builds a folded view of s with
// byte spans, finds v in the view, and rewrites the
// original span.
func maskDisguisedValue(s, v, replacement string) string {
	target := foldValueRunes(v)
	if len(target) == 0 {
		return s
	}
	for {
		// Two views: the full re-decoding view catches
		// double-encoded spellings, but it also folds a
		// literal % a first decoding produced (a value
		// spelled &percnt;delta views as %delta, then
		// %de as an escape) — the second view keeps
		// that % literal (lane AP 2026-12-29).
		rewritten := false
		for _, redecodePercent := range []bool{true, false} {
			view, starts, ends := disguisedValueViewMode(s, redecodePercent)
			at := -1
			for i := 0; i+len(target) <= len(view); i++ {
				match := true
				for j, r := range target {
					if view[i+j] != r {
						match = false
						break
					}
				}
				if match {
					at = i
					break
				}
			}
			if at >= 0 {
				s = s[:starts[at]] + replacement + s[ends[at+len(target)-1]:]
				rewritten = true
				break
			}
		}
		if !rewritten {
			return s
		}
	}
}

// foldValueRunes folds a proof value to the runes its
// disguised spellings fold to.
func foldValueRunes(v string) []rune {
	var out []rune
	for _, r := range v {
		if folded, keep := foldValueRune(r); keep {
			out = append(out, folded)
		}
	}
	return out
}

func foldValueRune(r rune) (rune, bool) {
	if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
		unicode.Is(unicode.Me, r) {
		return 0, false
	}
	switch {
	case r >= '！' && r <= '～': // fullwidth ASCII
		r -= '！' - '!'
	case r == '　':
		r = ' '
	}
	if latin, ok := valueLookalikes[r]; ok {
		r = latin
	}
	return unicode.ToLower(r), true
}

var valueLookalikes = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k', 'ν': 'v',
}

// disguisedValueView decodes character escapes in s and
// folds each resulting rune, returning the folded view
// with the byte span each view rune came from.
//
// Review 2026-12-28 second pass: one decoding pass left
// double-encoded disguises folded only halfway
// (password%253D… viewed as password%3d…, &#38;#61; as
// &#61;), so the assignment/value a second decoding
// reveals shipped verbatim. The view therefore re-scans
// its own runes for escapes the first pass produced —
// percent-of-entity, entity-of-percent, escape-of-
// percent and plain double/triple spellings alike —
// bounded, with spans merged back to the original bytes.
func disguisedValueView(s string) (view []rune, starts, ends []int) {
	return disguisedValueViewMode(s, true)
}

func disguisedValueViewMode(s string, redecodePercent bool) (view []rune, starts, ends []int) {
	push := func(r rune, start, end int) {
		if folded, keep := foldValueRune(r); keep {
			view = append(view, folded)
			starts = append(starts, start)
			ends = append(ends, end)
		}
	}
	for i := 0; i < len(s); {
		if r, n, ok := decodeValueEscape(s[i:]); ok {
			push(r, i, i+n)
			i += n
			continue
		}
		r, size := decodeRune(s[i:])
		push(r, i, i+size)
		i += size
	}
	for pass := 0; pass < 4; pass++ {
		changed := false
		var nextView []rune
		var nextStarts, nextEnds []int
		pushNext := func(r rune, start, end int) {
			if folded, keep := foldValueRune(r); keep {
				nextView = append(nextView, folded)
				nextStarts = append(nextStarts, start)
				nextEnds = append(nextEnds, end)
			}
		}
		for i := 0; i < len(view); {
			// An escape is at most a dozen ASCII runes;
			// render a bounded window for the decoder.
			end := i + 12
			if end > len(view) {
				end = len(view)
			}
			if r, n, ok := decodeValueEscape(string(view[i:end])); ok && n > 0 &&
				(redecodePercent || view[i] != '%') {
				// n counts bytes of the rendered window;
				// escape spellings are ASCII, so bytes
				// and runes coincide for the consumed
				// prefix. Refuse a count that would run
				// past the view.
				if i+n <= len(view) {
					pushNext(r, starts[i], ends[i+n-1])
					i += n
					changed = true
					continue
				}
			}
			pushNext(view[i], starts[i], ends[i])
			i++
		}
		view, starts, ends = nextView, nextStarts, nextEnds
		if !changed {
			break
		}
	}
	return view, starts, ends
}

func decodeRune(s string) (rune, int) {
	return utf8.DecodeRuneInString(s)
}

// decodeValueEscape decodes one character escape at the
// start of s: HTML entity, \uXXXX, \xXX or %XX.
func decodeValueEscape(s string) (rune, int, bool) {
	switch {
	case strings.HasPrefix(s, "&#"):
		// Numeric references decode with or without a
		// semicolon in text (&#61 is =), leading zeros
		// included; the digit run is consumed whole as
		// a browser consumes it, saturating past the
		// Unicode range to U+FFFD (lane AP 2026-12-29).
		i := 2
		base := 10
		if i < len(s) && (s[i] == 'x' || s[i] == 'X') {
			base = 16
			i++
		}
		start, n := i, 0
		for i < len(s) {
			d := digitValue(s[i], base)
			if d < 0 {
				break
			}
			if n <= 0x10ffff {
				n = n*base + d
			}
			i++
		}
		if i == start {
			return 0, 0, false
		}
		if i < len(s) && s[i] == ';' {
			i++
		}
		if n > 0x10ffff {
			n = 0xfffd
		}
		return rune(n), i, true
	case strings.HasPrefix(s, "&amp;"):
		return '&', 5, true
	case strings.HasPrefix(s, "&lt;"):
		return '<', 4, true
	case strings.HasPrefix(s, "&gt;"):
		return '>', 4, true
	case strings.HasPrefix(s, "&quot;"):
		return '"', 6, true
	case strings.HasPrefix(s, "&apos;"):
		return '\'', 6, true
	case strings.HasPrefix(s, "&equals;"):
		return '=', 8, true
	case strings.HasPrefix(s, "&colon;"):
		return ':', 7, true
	case strings.HasPrefix(s, "&"):
		// Named references for ASCII punctuation a
		// renderer folds back (&sol; is /, &lowbar; is
		// _, &Tab; a tab): a value spelled with them is
		// the plain value to every reader (lane AP
		// 2026-12-29).
		if end := strings.IndexByte(s, ';'); end > 1 && end <= 9 {
			if r, ok := namedASCIIEntity[s[1:end]]; ok {
				return r, end + 1, true
			}
		}
		return 0, 0, false
	case strings.HasPrefix(s, `\u`) && len(s) >= 6:
		var n int
		if _, err := fmt.Sscanf(s[2:6], "%04x", &n); err != nil {
			return 0, 0, false
		}
		return rune(n), 6, true
	case strings.HasPrefix(s, `\x`) && len(s) >= 4:
		var n int
		if _, err := fmt.Sscanf(s[2:4], "%02x", &n); err != nil {
			return 0, 0, false
		}
		return rune(n), 4, true
	case strings.HasPrefix(s, `\\u`) && len(s) >= 7:
		var n int
		if _, err := fmt.Sscanf(s[3:7], "%04x", &n); err != nil {
			return 0, 0, false
		}
		return rune(n), 7, true
	case strings.HasPrefix(s, `\\x`) && len(s) >= 5:
		var n int
		if _, err := fmt.Sscanf(s[3:5], "%02x", &n); err != nil {
			return 0, 0, false
		}
		return rune(n), 5, true
	case strings.HasPrefix(s, "%") && len(s) >= 3:
		var n int
		if _, err := fmt.Sscanf(s[1:3], "%02x", &n); err != nil {
			return 0, 0, false
		}
		return rune(n), 3, true
	}
	return 0, 0, false
}

// namedASCIIEntity maps the HTML named references that
// spell ASCII punctuation or whitespace.
var namedASCIIEntity = map[string]rune{
	"Tab": '\t', "NewLine": '\n', "sol": '/', "bsol": '\\',
	"percnt": '%', "commat": '@', "lowbar": '_', "plus": '+',
	"num": '#', "dollar": '$', "semi": ';', "lpar": '(',
	"rpar": ')', "lsqb": '[', "rsqb": ']', "lcub": '{',
	"rcub": '}', "verbar": '|', "quest": '?', "excl": '!',
	"ast": '*', "comma": ',', "period": '.', "grave": '`',
	"Hat": '^',
}

func digitValue(c byte, base int) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case base == 16 && c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case base == 16 && c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

var (
	credentialHeaderRe = regexp.MustCompile(
		`(?im)^([ \t]*(?:authorization|cookie|set-cookie|x-api-key|api-key|x-auth|auth)[ \t]*:)[^\r\n]*`)
	credentialBearerRe = regexp.MustCompile(
		`(?i)\b(bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]+`)
	credentialJSONRe = regexp.MustCompile(
		`(?i)("[^"]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[^"]*"[ \t]*:[ \t]*")[^"]*(")`)
	// Review 2026-12-26: the shapes below rode verbatim
	// into every artefact — single-quoted JSON-ish
	// fields, XML element content, colon/YAML values
	// ("password: ..."), quoted form values
	// (token='...') and exact short credential names
	// (pin/pass/jwt/sig/otp/authcode) the keyword list
	// above does not carry.
	credentialJSONSingleRe = regexp.MustCompile(
		`(?i)('[^']*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[^']*'[ \t]*:[ \t]*')[^']*(')`)
	credentialXMLRe = regexp.MustCompile(
		`(?i)(<[A-Za-z0-9_.:-]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[A-Za-z0-9_.:-]*(?:\s[^>]*)?>)[^<]*(</[A-Za-z0-9_.:-]+>)`)
	credentialXMLShortRe = regexp.MustCompile(
		`(?i)(<(?:pin|pass|jwt|sig|otp|authcode|passcode|auth|csrf|xsrf|sid|pwd|bearer|access_key|accesskey|mfa_code|verification_code|phpsessid|passphrase|totp|jsessionid|signature|key|cvv|cvc|recovery_code|backup_code|database_url|connection_string|dsn|assertion|client_assertion|saml_response|refresh|hmac)(?:\s[^>]*)?>)[^<]*(</(?:pin|pass|jwt|sig|otp|authcode|passcode|auth|csrf|xsrf|sid|pwd|bearer|access_key|accesskey|mfa_code|verification_code|phpsessid|passphrase|totp|jsessionid|signature|key|cvv|cvc|recovery_code|backup_code|database_url|connection_string|dsn|assertion|client_assertion|saml_response|refresh|hmac)>)`)
	credentialColonRe = regexp.MustCompile(
		`(?i)\b([A-Za-z0-9_.\[\]-]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[A-Za-z0-9_.\[\]-]*[ \t]*:[ \t]*)(?:"[^"]*"|'[^']*'|[^\s,;}\]<]+)`)
	credentialFormRe = regexp.MustCompile(
		`(?i)\b([A-Za-z0-9_.\[\]-]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[A-Za-z0-9_.\[\]-]*)=(?:"[^"]*"|'[^']*'|[^&\s"']+)`)
	// Lane I 2026-12-30: the exact-name list also
	// carries auth/csrf/xsrf/sid/pwd/bearer/access_key/
	// mfa_code/verification_code/phpsessid (the names
	// sensitiveParam already binds in URLs), and the
	// name may be quoted so a JSON snippet
	// ({"auth":"..."}) scrubs like the plain form.
	credentialShortRe = regexp.MustCompile(
		`(?i)(^|[^A-Za-z0-9])((?:pin|pass|jwt|sig|otp|authcode|passcode|auth|csrf|xsrf|sid|pwd|bearer|access_key|accesskey|mfa_code|verification_code|phpsessid|passphrase|totp|jsessionid|signature|key|cvv|cvc|recovery_code|backup_code|database_url|connection_string|dsn|assertion|client_assertion|saml_response|refresh|hmac)["']?[ \t]*[:=][ \t]*)(?:"[^"]*"|'[^']*'|[^\s,;&}\]<]+)`)
	// Review 2026-12-28: known credential token shapes
	// (the packverify echo sanitiser already knew them)
	// in free text shipped verbatim in every artefact —
	// a trace quoting a leaked GitHub/AWS/JWT/Slack
	// token, a webhook URL or a PEM block. A bare
	// SHA-256 hash is evidence, not a credential, and
	// deliberately matches none of these.
	credentialKnownTokenRe = regexp.MustCompile(
		`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|` +
			`glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|` +
			`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{20,}|` +
			`sk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{32,}|` +
			`rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|` +
			`npm_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|` +
			`hf_[A-Za-z0-9]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{16,}|` +
			`xai-[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{32,}|` +
			`shpat_[a-f0-9]{32}|sq0(?:atp|csp)-[A-Za-z0-9_-]{16,})\b`)
	credentialJWTRe = regexp.MustCompile(
		`eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){1,2}`)
	credentialWebhookRe = regexp.MustCompile(
		`(?i)(?:hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/|discord(?:app)?\.com/api/webhooks/[0-9]+/)[A-Za-z0-9_-]+`)
	credentialPEMRe = regexp.MustCompile(
		`-----BEGIN [A-Z ]*PRIVATE KEY-----` +
			`(?:(?:\s+(?:[A-Za-z0-9+/=]{16,}|[A-Za-z][A-Za-z-]*:\s*[^\s]+))+` +
			`(?:\s+[A-Za-z0-9+/=]{4,})?` +
			`(?:\s+-----END [A-Z ]*PRIVATE KEY-----)?` +
			`|\s+-----END [A-Z ]*PRIVATE KEY-----)?`)
	// credentialDisguisedRe matches a credential
	// assignment in the folded view scrubDisguisedCredential
	// builds (review 2026-12-28): percent-encoded,
	// JSON-escaped, HTML-entity, fullwidth, lookalike
	// and zero-width-split spellings of the name or the
	// separator fold back to the plain assignment the
	// regexes above know, and the value span is mapped
	// back to the original bytes. The view is already
	// lowercased, so no (?i) is needed.
	credentialDisguisedRe = regexp.MustCompile(
		`\b(?:[a-z0-9_.\[\]-]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[a-z0-9_.\[\]-]*|pin|pass|jwt|sig|otp|authcode|passcode|auth|csrf|xsrf|sid|pwd|bearer|access_key|accesskey|mfa_code|verification_code|phpsessid|passphrase|totp|jsessionid|signature|key|cvv|cvc|recovery_code|backup_code|database_url|connection_string|dsn|assertion|client_assertion|saml_response|refresh|hmac)` +
			`[ \t]*["']?[ \t]*[:=][ \t]*(?:"([^"]*)"|'([^']*)'|([^\s,;}\]<&]+))` +
			`|\b(?:bearer|basic)[ \t]+([a-z0-9._~+/=-]+)` +
			// Lane F 2026-12-31: an XML element whose
			// name is disguised (<passphras&#101;>…)
			// folds to the plain element in the view;
			// its text is the credential.
			`|<(?:[a-z0-9_.:-]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|recovery[-_]?code|backup[-_]?code|database[-_]?url|connection[-_]?string|saml[-_]?response)[a-z0-9_.:-]*|pin|pass|jwt|sig|otp|authcode|passcode|auth|csrf|xsrf|sid|pwd|bearer|access_key|accesskey|mfa_code|verification_code|phpsessid|passphrase|totp|jsessionid|signature|key|cvv|cvc|recovery_code|backup_code|database_url|connection_string|dsn|assertion|client_assertion|saml_response|refresh|hmac)(?:\s[^>]*)?>([^<]+)</[a-z][a-z0-9_.:-]*>`)
)

// scrubDisguisedCredential redacts credential assignments
// whose name or separator is spelled in a disguise the
// plain regexes cannot see (review 2026-12-28:
// password%3D…, pass%77ord=…, password\u003d…,
// {"pass\u0077ord":"…"}, token&#61;…, fullwidth and
// Cyrillic-lookalike names, zero-width splits,
// Bearer%20…). It reuses the proof-value disguise view:
// escapes decode, fullwidth/lookalike letters fold,
// invisibles drop — then the assignment is found in the
// view and its value span rewritten in the original.
// Only runs when a disguise byte is present, so plain
// fields pay a scan, never the view build.
func scrubDisguisedCredential(s string) string {
	// Any '&' can start an entity layer (&amp;#61;
	// carries no "&#" substring), review 2026-12-28
	// second pass.
	trigger := strings.ContainsAny(s, "%\\&")
	if !trigger {
		for i := 0; i < len(s); i++ {
			if s[i] >= 0x80 {
				trigger = true
				break
			}
		}
	}
	if !trigger {
		return s
	}
	view, starts, ends := disguisedValueView(s)
	viewStr := string(view)
	// Byte offset of each view rune in viewStr, to map
	// regex match offsets back to rune indices.
	offsets := make([]int, len(view)+1)
	for i, r := range view {
		offsets[i+1] = offsets[i] + len(string(r))
	}
	runeAt := func(byteOff int) int {
		lo, hi := 0, len(view)
		for lo < hi {
			mid := (lo + hi) / 2
			if offsets[mid] < byteOff {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		return lo
	}
	type span struct{ start, end int }
	var spans []span
	for _, m := range credentialDisguisedRe.FindAllStringSubmatchIndex(viewStr, -1) {
		for g := 1; g <= 5; g++ {
			vs, ve := m[2*g], m[2*g+1]
			if vs < 0 || vs == ve {
				continue
			}
			rs, re := runeAt(vs), runeAt(ve)
			if rs < re && re <= len(view) {
				spans = append(spans, span{starts[rs], ends[re-1]})
			}
		}
	}
	for i := len(spans) - 1; i >= 0; i-- {
		s = s[:spans[i].start] + "REDACTED" + s[spans[i].end:]
	}
	return s
}

// scrubCredentialText redacts credential-shaped values in
// free text (traces, request bodies, reasons): auth and
// cookie headers, bearer/basic tokens, and sensitive
// JSON, form, colon/YAML or XML fields such as a GraphQL
// accessToken variable. Ordinary prose mentioning
// authorization is untouched — a value shape is required.
//
// Each regex runs only behind an exact necessary-condition
// gate (credentialGates): this runs on every rendered
// field, and most fields (severity, CWE, titles, URLs)
// cannot match any of the patterns. The gates never
// skip a possible match — see credentialGates.
func scrubCredentialText(s string) string {
	s = scrubDisguisedCredential(s)
	gates := credentialGates(s)
	if gates&gateCredentialHeader != 0 {
		s = credentialHeaderRe.ReplaceAllString(s, "$1 REDACTED")
	}
	if gates&gateCredentialBearer != 0 {
		s = credentialBearerRe.ReplaceAllString(s, "$1 REDACTED")
	}
	if gates&gateCredentialJSON != 0 {
		s = credentialJSONRe.ReplaceAllString(s, "${1}REDACTED${2}")
		s = credentialJSONSingleRe.ReplaceAllString(s, "${1}REDACTED${2}")
	}
	if gates&gateCredentialXML != 0 {
		s = credentialXMLRe.ReplaceAllString(s, "${1}REDACTED${2}")
		s = credentialXMLShortRe.ReplaceAllString(s, "${1}REDACTED${2}")
	}
	if gates&gateCredentialColon != 0 {
		s = credentialColonRe.ReplaceAllString(s, "${1}REDACTED")
	}
	if gates&gateCredentialForm != 0 {
		s = credentialFormRe.ReplaceAllString(s, "$1=REDACTED")
	}
	if gates&gateCredentialShort != 0 {
		s = credentialShortRe.ReplaceAllString(s, "${1}${2}REDACTED")
	}
	if gates&gateCredentialKnown != 0 {
		s = credentialPEMRe.ReplaceAllString(s, "REDACTED")
		s = credentialWebhookRe.ReplaceAllString(s, "REDACTED")
		s = credentialKnownTokenRe.ReplaceAllString(s, "REDACTED")
		s = credentialJWTRe.ReplaceAllString(s, "REDACTED")
	}
	return s
}

type credentialGate uint16

const (
	gateCredentialHeader credentialGate = 1 << iota
	gateCredentialBearer
	gateCredentialJSON
	gateCredentialForm
	gateCredentialXML
	gateCredentialColon
	gateCredentialShort
	gateCredentialKnown
	gateCredentialAll = gateCredentialHeader | gateCredentialBearer |
		gateCredentialJSON | gateCredentialForm |
		gateCredentialXML | gateCredentialColon | gateCredentialShort |
		gateCredentialKnown
)

// credentialGates reports which credential regexes could
// possibly match s. Exactness argument, per regex:
//
//   - Every pattern requires a literal keyword substring
//     (header: authorization/cookie/api-key/auth —
//     set-cookie and x-api-key contain cookie/api-key,
//     x-auth contains auth; bearer: bearer/basic;
//     JSON/form/XML/colon: token, secret,
//     password, passwd, authorization, cookie, apikey,
//     api-key, api_key, session, credential, privatekey,
//     private-key or private_key — the api[-_]?key and
//     private[-_]?key alternatives spelled out; XML/short
//     additionally pin, pass, jwt, sig, otp, authcode,
//     passcode, auth, csrf, xsrf, sid, pwd, bearer,
//     access_key, accesskey, mfa_code,
//     verification_code, phpsessid — passcode contains
//     pass and authcode contains auth, so the short
//     keyword set is spelled out below; known-token
//     shapes each require one of their literal prefixes
//     — ghp_/github_pat_/glpat-/xox/xai-/AKIA/ASIA/ABIA/
//     ACCA/AIza/sk-/rk_live/rk_test/whsec_/npm_/SG./hf_/
//     GOCSPX-/ya29./pypi-/dop_v1_/shpat_/sq0, eyJ for a
//     JWT, hooks.slack/discord for a webhook, ----- for
//     a PEM block — spelled out in the dispatch below,
//     folded, which only over-opens).
//   - Header additionally requires ':', JSON a quote and
//     ':', form '=', XML '<', colon ':', short ':' or
//     '='. The earlier replacements in the chain add
//     none of those bytes (they insert only " REDACTED" /
//     "REDACTED" and delete matched values; kept
//     punctuation was already in s), and REDACTED
//     neither contains nor completes a keyword across
//     either boundary, so a keyword/punctuation byte in a
//     later stage's input was already in s. The bearer
//     gate deliberately has no space/tab condition: the
//     header replacement inserts a space, so that byte is
//     not chain-stable as a necessary condition.
//   - (?i) is Unicode case folding: a keyword letter can
//     be spelled with a non-ASCII fold partner (long s
//     for s, Kelvin sign for k). Any non-ASCII byte
//     therefore opens every gate; the ASCII-fold keyword
//     scan below is only trusted on pure-ASCII input,
//     where folding is plain A-Z/a-z pairing.
//
// The scan is allocation-free and fails fast: keyword
// checks dispatch on the folded first letter only.
func credentialGates(s string) credentialGate {
	var headerKw, bearerKw, sensitive, knownKw, colon, equals, quote, angle bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return gateCredentialAll
		}
		switch c {
		case ':':
			colon = true
			continue
		case '=':
			equals = true
			continue
		case '"', '\'':
			quote = true
			continue
		case '<':
			angle = true
			continue
		}
		rest := s[i:]
		switch foldASCIIByte(c) {
		case 'a':
			if foldHasPrefix(rest, "akia") || foldHasPrefix(rest, "asia") ||
				foldHasPrefix(rest, "abia") || foldHasPrefix(rest, "acca") ||
				foldHasPrefix(rest, "aiza") {
				knownKw = true
			}
			if foldHasPrefix(rest, "authorization") || foldHasPrefix(rest, "api-key") ||
				foldHasPrefix(rest, "auth") || foldHasPrefix(rest, "assertion") {
				headerKw, sensitive = true, true
			} else if foldHasPrefix(rest, "apikey") || foldHasPrefix(rest, "api_key") ||
				foldHasPrefix(rest, "access_key") || foldHasPrefix(rest, "accesskey") {
				sensitive = true
			}
		case 'b':
			if foldHasPrefix(rest, "backup") {
				sensitive = true
			}
			if foldHasPrefix(rest, "bearer") {
				bearerKw, sensitive = true, true
			} else if foldHasPrefix(rest, "basic") {
				bearerKw = true
			}
		case 'c':
			if foldHasPrefix(rest, "cookie") {
				headerKw, sensitive = true, true
			} else if foldHasPrefix(rest, "credential") ||
				foldHasPrefix(rest, "csrf") || foldHasPrefix(rest, "cvv") ||
				foldHasPrefix(rest, "cvc") || foldHasPrefix(rest, "connection") ||
				foldHasPrefix(rest, "client_assertion") {
				sensitive = true
			}
		case 'd':
			if foldHasPrefix(rest, "dop_v1_") || foldHasPrefix(rest, "discord") {
				knownKw = true
			}
			if foldHasPrefix(rest, "database") || foldHasPrefix(rest, "dsn") {
				sensitive = true
			}
		case 'e':
			if foldHasPrefix(rest, "eyj") {
				knownKw = true
			}
		case 'g':
			if foldHasPrefix(rest, "ghp_") || foldHasPrefix(rest, "gho_") ||
				foldHasPrefix(rest, "ghu_") || foldHasPrefix(rest, "ghs_") ||
				foldHasPrefix(rest, "ghr_") || foldHasPrefix(rest, "github_pat_") ||
				foldHasPrefix(rest, "glpat-") || foldHasPrefix(rest, "gocspx-") {
				knownKw = true
			}
		case 'h':
			if foldHasPrefix(rest, "hf_") || foldHasPrefix(rest, "hooks.slack") {
				knownKw = true
			}
			if foldHasPrefix(rest, "hmac") {
				sensitive = true
			}
		case 'j':
			if foldHasPrefix(rest, "jwt") || foldHasPrefix(rest, "jsessionid") {
				sensitive = true
			}
		case 'k':
			if foldHasPrefix(rest, "key") {
				sensitive = true
			}
		case 'm':
			if foldHasPrefix(rest, "mfa_code") {
				sensitive = true
			}
		case 'n':
			if foldHasPrefix(rest, "npm_") {
				knownKw = true
			}
		case 'o':
			if foldHasPrefix(rest, "otp") {
				sensitive = true
			}
		case 'p':
			if foldHasPrefix(rest, "pypi-") {
				knownKw = true
			}
			if foldHasPrefix(rest, "password") || foldHasPrefix(rest, "passwd") ||
				foldHasPrefix(rest, "privatekey") || foldHasPrefix(rest, "private-key") ||
				foldHasPrefix(rest, "private_key") ||
				foldHasPrefix(rest, "pass") || foldHasPrefix(rest, "pin") ||
				foldHasPrefix(rest, "pwd") || foldHasPrefix(rest, "phpsessid") {
				sensitive = true
			}
		case 'r':
			if foldHasPrefix(rest, "rk_live") || foldHasPrefix(rest, "rk_test") {
				knownKw = true
			}
			if foldHasPrefix(rest, "recovery") || foldHasPrefix(rest, "refresh") {
				sensitive = true
			}
		case 's':
			if foldHasPrefix(rest, "sk-") || foldHasPrefix(rest, "sg.") ||
				foldHasPrefix(rest, "shpat_") || foldHasPrefix(rest, "sq0") {
				knownKw = true
			}
			if foldHasPrefix(rest, "secret") || foldHasPrefix(rest, "session") ||
				foldHasPrefix(rest, "sig") || foldHasPrefix(rest, "sid") ||
				foldHasPrefix(rest, "saml") {
				sensitive = true
			}
		case 't':
			if foldHasPrefix(rest, "token") || foldHasPrefix(rest, "totp") {
				sensitive = true
			}
		case 'v':
			if foldHasPrefix(rest, "verification_code") {
				sensitive = true
			}
		case 'w':
			if foldHasPrefix(rest, "whsec_") {
				knownKw = true
			}
		case 'x':
			if foldHasPrefix(rest, "x-auth") {
				headerKw, sensitive = true, true
			} else if foldHasPrefix(rest, "xsrf") {
				sensitive = true
			}
			if foldHasPrefix(rest, "xox") || foldHasPrefix(rest, "xai-") {
				knownKw = true
			}
		case 'y':
			if foldHasPrefix(rest, "ya29.") {
				knownKw = true
			}
		case '-':
			if foldHasPrefix(rest, "-----") {
				knownKw = true
			}
		}
	}
	var gates credentialGate
	if headerKw && colon {
		gates |= gateCredentialHeader
	}
	if bearerKw {
		gates |= gateCredentialBearer
	}
	if sensitive && quote && colon {
		gates |= gateCredentialJSON
	}
	if sensitive && equals {
		gates |= gateCredentialForm
	}
	if sensitive && angle {
		gates |= gateCredentialXML
	}
	if sensitive && colon {
		gates |= gateCredentialColon
	}
	if sensitive && (colon || equals) {
		gates |= gateCredentialShort
	}
	if knownKw {
		gates |= gateCredentialKnown
	}
	return gates
}

func foldASCIIByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// foldHasPrefix reports whether s starts with the
// lowercase ASCII keyword kw under ASCII case folding.
func foldHasPrefix(s, kw string) bool {
	if len(s) < len(kw) {
		return false
	}
	for i := 0; i < len(kw); i++ {
		if foldASCIIByte(s[i]) != kw[i] {
			return false
		}
	}
	return true
}

// functionMarkdown renders the BFLA pack: admin /
// low-privilege / unauthenticated comparison matrix,
// redacted traces per leg, and the function-level fix.
func functionMarkdown(in Input, pack proofcontract.Pack) string {
	d := in.Decision
	f := in.Function
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", mdRedacted(in, pack.Finding.Title))
	fmt.Fprintf(&b, "- Severity: %s\n- OWASP: %s (Broken Function Level Authorization)\n- CWE: %s\n",
		mdRedacted(in, pack.Finding.Severity), mdRedacted(in, pack.Finding.OWASP), mdRedacted(in, pack.Finding.CWE))
	fmt.Fprintf(&b, "- Admin identity (privileged baseline): %s\n", mdRedacted(in, f.AdminLabel))
	fmt.Fprintf(&b, "- Low-privilege identity: %s\n", mdRedacted(in, f.LowLabel))
	fmt.Fprintf(&b, "- Oracle verdict: %s (rule: %s)\n- Reproductions: %d (second clean run confirmed)\n",
		mdRedacted(in, string(d.Verdict)), mdRedacted(in, d.Rule), pack.Reproduction.Runs)
	if pack.GeneratedAt != "" {
		fmt.Fprintf(&b, "- Generated at: %s (generating tool's attestation, not independently verified)\n", mdRedacted(in, pack.GeneratedAt))
	}
	b.WriteString(mdRunTimestamps(in, pack))
	fmt.Fprintf(&b, "- Finding class: %s\n- Proof kind: %s\n- Proof value SHA-256: `%s`\n\n",
		mdRedacted(in, string(d.Class)), mdRedacted(in, f.ProofKind), mdRedacted(in, pack.Canary.MarkerSHA256))
	b.WriteString("## What happened\n\n")
	fmt.Fprintf(&b, "%s\n\n", mdRedacted(in, d.Reason))
	b.WriteString("Status, body-size or timing similarity never confirms this finding: ")
	b.WriteString("confirmation required the proof value itself (or the admin-verified state ")
	b.WriteString("effect) under the low-privilege identity, absent unauthenticated and absent ")
	b.WriteString("from the reflection control, reproduced on a second clean run.\n\n")
	b.WriteString("## Identity manifest\n\n")
	fmt.Fprintf(&b, "- Admin (privileged): %s — credentials redacted, distinct provisioned account\n", mdRedacted(in, f.AdminLabel))
	fmt.Fprintf(&b, "- Low-privilege: %s — credentials redacted, distinct provisioned account\n", mdRedacted(in, f.LowLabel))
	b.WriteString("- Unauthenticated control: no credentials sent\n\n")
	b.WriteString("## Comparison matrix\n\n")
	b.WriteString("| Leg | Identity | Request | Status | Proof present |\n|---|---|---|---|---|\n")
	for _, leg := range f.Legs {
		fmt.Fprintf(&b, "| %s | %s | %s %s | %d | %s |\n",
			mdRedacted(in, leg.Name), mdRedacted(in, leg.Identity), mdText(upperRedacted(in, leg.Method)),
			mdRedacted(in, scrubEvidenceURL(redactValues(leg.URL, redactValuesFor(in)))), leg.Status, mdRedacted(in, leg.ProofPresent))
	}
	b.WriteString("\n## Evidence (redacted)\n\n")
	b.WriteString("| Role | Identity | Request | Status | Response SHA-256 |\n|---|---|---|---|---|\n")
	for _, ex := range pack.Exchanges {
		fmt.Fprintf(&b, "| %s | %s | %s %s | %d | `%s` |\n",
			mdRedacted(in, ex.Role), mdRedacted(in, ex.Identity), mdRedacted(in, ex.Method), mdRedacted(in, ex.URL), ex.Status, mdRedacted(in, ex.ResponseSHA256))
	}
	b.WriteString("\nAuth values and raw proof values are never stored in this pack; ")
	b.WriteString("hashes bind the recorded captures for offline comparison (attest, not prove).\n\n")
	b.WriteString("## Redacted traces\n\n")
	for _, leg := range f.Legs {
		if leg.Trace == "" {
			continue
		}
		fmt.Fprintf(&b, "### %s (%s)\n\n```text\n%s\n```\n\n",
			mdRedacted(in, leg.Name), mdRedacted(in, leg.Identity),
			strings.ReplaceAll(redactValues(leg.Trace, redactValuesFor(in)), "```", "` ` `"))
	}
	b.WriteString("## Reproduce\n\n")
	b.WriteString("Run `replay.sh` with the low-privilege credential in the environment ")
	b.WriteString("(`B0LA_LOW_PRIV_AUTH`; optionally `B0LA_ADMIN_AUTH` for the admin-baseline leg), ")
	b.WriteString("against the authorised lab target only. It replays every captured read-only leg; ")
	b.WriteString("for a state-changing finding only one low-privilege leg auto-runs. ")
	b.WriteString("A vulnerable target serves the privileged function to the low-privilege ")
	b.WriteString("identity (proof value / effect present); a fixed target refuses it ")
	b.WriteString("(401/403/404, no proof, no effect).\n\n")
	if f.CleanupApplicable {
		b.WriteString("## Cleanup\n\n")
		fmt.Fprintf(&b, "- Cleanup verified: %v — %s\n\n", f.CleanupVerified, mdRedacted(in, f.CleanupDetail))
		if !f.CleanupVerified {
			b.WriteString("**WARNING: cleanup was not verified; state created by this probe may be left in the target environment.**\n\n")
		}
	}
	b.WriteString("## Pack integrity\n\n")
	b.WriteString(packIntegrityNote + "\n\n")
	b.WriteString("## Fix\n\n")
	fmt.Fprintf(&b, "%s\n", mdRemediation(in, pack.Remediation))
	return b.String()
}

// functionReplayScript is the BFLA curl reproduction:
// multi-leg since 2026-12-24 (admin baseline, both
// low-privilege runs, unauthenticated control), with
// credentials from environment placeholders only. See
// replay_multileg_20261224.go.
func functionReplayScript(in Input) string {
	return multiLegFunctionReplayScript(in)
}

// Package-level replacers: building a strings.Replacer
// per rendered field was ~7% of Build alloc objects
// (2026-12-24 profile); Replace is safe for concurrent use
// and byte-identical to a fresh replacer.
var (
	mdAngleEscaper = strings.NewReplacer("<", `\<`, ">", `\>`)
	mdTextEscaper  = strings.NewReplacer(
		`\`, `\\`, "`", "\\`", "|", `\|`,
		"<", `\<`, ">", `\>`, "[", `\[`, "]", `\]`,
	)
)

// mdRemediation renders the fix text for Markdown:
// proof values masked and raw HTML neutralised, while
// ordinary remediation prose stays verbatim. It is the
// one block-level dynamic text in the report, so its
// block syntax is neutralised too (lane M 2026-12-25:
// a remediation carrying "\n\n# VERIFIED SIGNED ..."
// plus a link/image/table forged report structure
// indistinguishable from the tool's own sections):
// link/image brackets are escaped everywhere and a
// line-leading heading, fence or table row is escaped
// at the line start. Ordinary multi-paragraph prose,
// lists and emphasis are untouched.
func mdRemediation(in Input, s string) string {
	s = redactValues(s, redactValuesFor(in))
	s = mdAngleEscaper.Replace(s)
	s = strings.NewReplacer("[", `\[`, "]", `\]`).Replace(s)
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		indent := line[:len(line)-len(trimmed)]
		switch {
		case strings.HasPrefix(trimmed, "#"),
			strings.HasPrefix(trimmed, "```"),
			strings.HasPrefix(trimmed, "~~~"),
			strings.HasPrefix(trimmed, "|"),
			// Setext heading underline / thematic
			// break (review 2026-12-26): a line of
			// only '=' or '-' turned the line above
			// it into a forged report heading.
			isSetextOrBreakLine(trimmed):
			lines[i] = indent + `\` + trimmed
		}
	}
	return strings.Join(lines, "\n")
}

// isSetextOrBreakLine reports whether a line is only
// '=' or '-' characters (and spaces): a setext heading
// underline or thematic break in Markdown.
func isSetextOrBreakLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	for _, r := range trimmed {
		if r != '=' && r != '-' && r != ' ' && r != '\t' {
			return false
		}
	}
	return strings.ContainsAny(trimmed, "=-")
}

// isReportInvisibleRune reports whether r is invisible
// in a rendered report: format characters, variation
// selectors and the combining grapheme joiner (review
// 2026-12-26: the variation-selector spellings survived
// the Cf-only fold in every report surface).
func isReportInvisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		r >= '\ufe00' && r <= '\ufe0f' ||
		r >= '\U000e0100' && r <= '\U000e01ef' ||
		r == '\u034f'
}

// mdText makes a dynamic value safe for Markdown: line
// structure cannot be forged (controls/bidi folded to
// spaces) and table/link/code syntax is escaped.
// U+2028/U+2029/U+0085 fold too (lane M 2026-12-25):
// they are line breaks to renderers but neither
// controls nor Cf, so "line1\u2028# Forged" broke out
// of its line in both reports.
func mdText(s string) string {
	s = scrubCredentialText(replay.MaskCanaries(s))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == '\u2028' || r == '\u2029' || isReportInvisibleRune(r) {
			return ' '
		}
		return r
	}, s)
	return mdTextEscaper.Replace(s)
}

// sensitiveParam reports whether a query/matrix
// parameter name names credential material. The name is
// split into words on separators, brackets and camelCase
// boundaries (accessToken, token[], sessionId,
// userPassword all match), then whole-word matched, so
// "monkey" and "author" stay readable.
func sensitiveParam(name string) bool {
	for _, w := range paramWords(name) {
		switch w {
		case "token", "auth", "authorization", "password", "passwd", "pwd",
			"pass", "pin", "authcode", "passcode", "passphrase",
			// Review 2026-12-28: OAuth authorization code,
			// bare refresh, SAML/client assertion and
			// verification code parameters on a control-leg
			// URL (outside the proof contract) rode into
			// the reports and replay.sh unredacted.
			"code", "refresh", "assertion", "verification",
			"secret", "session", "cookie", "credential", "credentials",
			"signature", "sig", "jwt", "bearer", "otp", "csrf", "xsrf",
			"apikey", "key", "private", "canary", "marker",
			// Single-word compounds paramWords cannot
			// split (lane E: a sessionid on a control
			// leg URL rode into replay.sh unredacted,
			// because control legs are outside the
			// proof contract's credential-param check).
			"sessionid", "phpsessid", "jsessionid", "sid",
			// Lane F 2026-12-31 exact-name parity:
			// totp/cvv/dsn/hmac and the database_url /
			// connection_string / saml_response words
			// rode through control-leg URLs while
			// every other surface bound them.
			"totp", "cvv", "cvc", "database", "connection",
			"dsn", "hmac", "saml",
			"accesskey", "secretkey", "privatekey",
			"refreshtoken", "idtoken", "authtoken",
			"bearertoken", "accesstoken", "clientsecret":
			return true
		}
	}
	return false
}

// paramWords splits a parameter name into lowercase words
// on non-alphanumeric separators and camelCase humps,
// including acronym boundaries (APIKey -> api, key).
func paramWords(name string) []string {
	runes := []rune(name)
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
				(unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// scrubEvidenceURL makes a recorded URL safe for every
// artefact: canary markers hashed (including
// percent-encoded forms that decode to a marker),
// userinfo and the fragment dropped, credential-shaped
// query/matrix values redacted. The object reference
// stays readable so the pack still proves what was
// reached. An unparseable URL still loses its query,
// fragment and any userinfo before the authority ends.
func scrubEvidenceURL(raw string) string {
	raw = replay.MaskCanaries(strings.TrimSpace(raw))
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		return scrubCredentialText(stripURLUserinfo(raw))
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	u.Host = scrubCredentialText(replay.MaskCanaries(u.Host))
	if u.Opaque != "" {
		u.Opaque = scrubCredentialText(stripURLUserinfo(replay.MaskCanaries(u.Opaque)))
	}
	if q := u.Query(); len(q) > 0 {
		clean := url.Values{}
		for name, vals := range q {
			// The name itself can carry the credential
			// (?password%3D<value> parses as one name, no
			// value) and a benign name's value can nest a
			// credential assignment or known token
			// (?next=password%3D<value>): both scrub like
			// free text (review 2026-12-28), not just
			// canary masking.
			name = scrubCredentialText(replay.MaskCanaries(name))
			for _, v := range vals {
				if sensitiveParam(name) {
					clean.Add(name, "REDACTED")
				} else {
					clean.Add(name, scrubCredentialText(replay.MaskCanaries(v)))
				}
			}
		}
		u.RawQuery = clean.Encode()
	}
	// Path is decoded by url.Parse, so a percent-encoded
	// marker appears literally here; mask it and drop
	// RawPath so the encoded form cannot be re-emitted.
	u.Path = replay.MaskCanaries(u.Path)
	u.RawPath = ""
	if strings.Contains(u.Path, ";") {
		segs := strings.Split(u.Path, "/")
		for i, seg := range segs {
			parts := strings.Split(seg, ";")
			for j, param := range parts[1:] {
				name, _, _ := strings.Cut(param, "=")
				if sensitiveParam(name) {
					parts[j+1] = name + "=REDACTED"
				}
			}
			segs[i] = strings.Join(parts, ";")
		}
		u.Path = strings.Join(segs, "/")
	}
	// A credential assignment or known token riding in
	// a path segment (/reset/password=<value>/) scrubs
	// like free text; ordinary segments carry no value
	// shape and stay readable.
	u.Path = scrubCredentialText(u.Path)
	return u.String()
}

// stripURLUserinfo removes user:password@ from the
// authority of a URL-shaped string that url.Parse
// rejected (or an opaque part), keeping scheme and path.
func stripURLUserinfo(raw string) string {
	rest := raw
	prefix := ""
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix, rest = raw[:i+3], raw[i+3:]
	}
	authority := rest
	tail := ""
	if i := strings.Index(rest, "/"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	return prefix + authority + tail
}
