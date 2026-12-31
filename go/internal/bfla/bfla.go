// Package bfla is the vertical (function-level)
// confirmation probe: it replays one recorded
// privileged request as a low-privilege identity
// against an admin baseline and lets deterministic
// proof — never status, size or timing similarity —
// decide whether broken function level authorization
// (OWASP API5:2023) is confirmed.
//
// This closes the gap the adminpath inventory named:
// adminpath can signal that a privileged route was
// served to another identity, but only this probe can
// confirm it, because only here are the admin
// baseline, the low-privilege replay, the
// unauthenticated public baseline, the reflection
// control and the second clean run all observed under
// one judge.
//
// Proof shapes (exactly one decides a run):
//
//   - Response proof: the admin baseline response
//     contains a canary marker or an operator-declared
//     private value, and the low-privilege response
//     contains the same value, while the
//     unauthenticated response and the reflection
//     control do not, and the proof object does not
//     declare itself public or shared with the
//     low-privilege identity in either body (lane AL
//     2026-12-24, parity with oracle.Judge).
//   - State proof: a verify read-back, fetched as the
//     admin, shows the privileged effect after the
//     low-privilege action and did not show it before.
//     With {{marker}} templating each leg plants a
//     fresh canary, so the admin baseline can never
//     contaminate attribution of the low-privilege
//     leg. A fixed effect value instead requires a
//     restore leg that resets state between legs,
//     verified by read-back; without it the probe
//     refuses before any traffic, because an effect
//     the admin baseline already caused proves
//     nothing about the low-privilege identity.
//   - No proof supplied: the probe still runs, but a
//     served low-privilege response is INCONCLUSIVE
//     at most. Similarity is a signal, not a finding.
//
// Safety defaults mirror the replay engine: scope
// allowlist (localhost default) pre-checked for every
// leg URL before any traffic, state-changing methods
// refused without the engine's AllowStateChanging
// opt-in, redirects captured not followed, auth swap
// total, traces redacted.
package bfla

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/readbody"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Proof kinds.
const (
	ProofCanary  = "canary_marker"
	ProofPrivate = "private_value"
	ProofState   = "state_change"
	ProofNone    = "none"
)

// Judge rules. The function_ prefix keeps vertical
// verdicts unmistakable next to object-level rules in
// reports and SARIF.
const (
	RulePrivilegedProof = "function_privileged_proof"
	RuleStateEffect     = "function_state_effect_verified"
	RuleRefused         = "function_refused"
	RuleNoProof         = "function_no_privileged_proof"
	RuleServedUnproven  = "function_served_unproven"
	RulePublicAccess    = "function_public_access"
	RuleReflected       = "function_reflected_input"
	RuleBaselineFailed  = "admin_baseline_failed"
	RuleTransportError  = "function_transport_error"
	RuleServerError     = "function_server_error"
	RuleRedirect        = "function_redirect"
	RuleStateAmbiguous  = "function_state_ambiguous"
	RuleAlreadyEffected = "function_state_already_effected"
	RuleControlFailed   = "function_control_failed"
	RuleNotReproduced   = "function_not_reproduced"
)

// ErrWritesNotAllowed is returned when a state-changing
// action (or restore) is planned but the engine was not
// opted into state-changing replay.
var ErrWritesNotAllowed = errors.New("verify-action: state-changing method requires AllowStateChanging opt-in (--allow-writes)")

// ErrInvalidInput is returned for operator input that
// cannot produce deterministic proof. It is always
// raised before any traffic.
var ErrInvalidInput = errors.New("verify-action: invalid input")

// recordedLabel labels the recorded privileged request.
// It must differ from every replaying identity or the
// engine's same-identity guard fires; the auth actually
// presented is always the identity passed to Replay.
const recordedLabel = "verify-action-recorded"

// UnauthenticatedLabel is the synthetic no-credentials
// identity used for the public baseline leg.
const UnauthenticatedLabel = "unauthenticated"

// Input is one vertical confirmation probe.
type Input struct {
	Engine *replay.Engine
	Admin  models.Identity // privileged baseline identity
	Low    models.Identity // low-privilege identity
	// Request is the recorded privileged request:
	// method, URL, non-auth headers and body. URL and
	// body may contain {{marker}}, substituted with a
	// fresh canary per leg.
	Request models.Exchange
	// Marker is a canary marker the privileged function
	// serves (response proof), or, with VerifyURL, the
	// effect value the admin read-back must show.
	Marker string
	// ExpectContains is an operator-declared private /
	// effect value (distinctive, at least
	// oracle.MinPrivateValueLen characters).
	ExpectContains string
	// ExpectAbsent, with VerifyURL and Restore, proves
	// a destructive privileged function: the value is
	// present in the admin read-back before the action
	// and gone after it.
	ExpectAbsent string
	// VerifyURL is the admin read-back URL (GET). It
	// may contain {{marker}}. Setting it selects state
	// proof over response proof.
	VerifyURL string
	// Restore, when non-nil, is replayed as the admin
	// to reset state after an effected leg (fixed
	// effect values) or to clean up a templated canary.
	// URL and body may contain {{marker}}.
	Restore *models.Exchange
}

// Leg is one executed leg, for the comparison matrix
// and redacted traces in evidence packs.
type Leg struct {
	Name         string
	Identity     string
	Result       replay.Result
	ProofPresent string // "yes" | "no" | "-"
	Trace        string // redacted, proof values masked
}

// Result is the full probe record.
type Result struct {
	Decision  oracle.Decision
	ProofKind string
	// ProofHash binds the proof value (SHA-256). For
	// templated state proof it is the first
	// low-privilege leg's fresh marker hash.
	ProofHash  string
	BaselineOK bool
	Admin      replay.Result
	LowFirst   replay.Result
	LowSecond  replay.Result
	Unauth     replay.Result
	Reflection replay.Result
	Legs       []Leg
	// CleanupApplicable is true when state was (or
	// could have been) changed and cleanup/reset was
	// expected. CleanupVerified is true when every
	// needed restore was read-back verified, or when
	// no cleanup was applicable.
	CleanupApplicable bool
	CleanupVerified   bool
	CleanupDetail     string
	// RedactValues are the raw proof values (fixed
	// expectation and every fresh marker minted) and
	// the identities' auth values, held in memory only
	// so traces and evidence artefacts can mask them.
	// Never print these.
	RedactValues []string
}

// legObs is the judge's view of one action leg.
type legObs struct {
	Status       int
	TransportErr string
	ProofPresent bool // response proof value in body
	// DeclPublic / DeclShared: the proof-bearing object
	// declares itself public / shared with the
	// low-privilege identity in this leg's body
	// (ancestor of the proof value only).
	DeclPublic       bool
	DeclShared       bool
	EffectPresent    bool // state proof: effect verified post-action
	PreStateWrong    bool // state already effected/absent before action; action skipped
	VerifyUnreadable bool // admin read-back could not be judged
	Skipped          bool
}

// RunObservation is everything JudgeRun may look at.
type RunObservation struct {
	AdminLabel     string
	LowLabel       string
	Method         string
	ProofKind      string
	ProofHash      string
	BaselineOK     bool
	BaselineReason string
	// AdminDeclPublic / AdminDeclShared: the proof
	// object declares itself public / shared with the
	// low-privilege identity in the ADMIN baseline
	// body, even if the low-privilege view strips the
	// declaration.
	AdminDeclPublic bool
	AdminDeclShared bool
	// UnauthDeclPublic / UnauthDeclShared: the
	// unauthenticated control body declares the served
	// object public / shared with the low-privilege
	// identity. That body carries no proof value, so
	// the needle-ancestor check never ran on it; the
	// declaration anywhere in it downgrades a response
	// proof (lane BS wave10, 2026-12-30).
	UnauthDeclPublic bool
	UnauthDeclShared bool
	Low              legObs
	Unauth           legObs
	// ReflectionEcho: the junk-parameter control
	// echoed the proof value back.
	ReflectionEcho bool
	// ReflectionFailed: the control leg itself could
	// not be judged (transport/server error).
	ReflectionFailed bool
}

func (in Input) method() string {
	m := strings.ToUpper(strings.TrimSpace(in.Request.Method))
	if m == "" {
		return "GET"
	}
	return m
}

func (in Input) templated() bool {
	parts := []string{in.Request.URL, in.Request.RequestBody, in.VerifyURL}
	if in.Restore != nil {
		parts = append(parts, in.Restore.URL, in.Restore.RequestBody)
	}
	for _, p := range parts {
		if strings.Contains(p, "{{marker}}") {
			return true
		}
	}
	return false
}

// templatedProof reports whether the fresh per-leg
// marker itself is the state-effect proof (as opposed
// to a fixed expectation that merely rides along).
func (in Input) templatedProof() bool {
	return in.templated() && in.Marker == "" && in.ExpectContains == "" && in.ExpectAbsent == ""
}

func (in Input) stateMode() bool { return strings.TrimSpace(in.VerifyURL) != "" }

func (in Input) proofKind() string {
	switch {
	case in.stateMode():
		return ProofState
	case in.Marker != "":
		return ProofCanary
	case in.ExpectContains != "":
		return ProofPrivate
	default:
		return ProofNone
	}
}

// fixedProof is the operator-declared proof/effect
// value, or "" for templated/no-proof probes.
func (in Input) fixedProof() string {
	if in.Marker != "" {
		return in.Marker
	}
	if in.ExpectContains != "" {
		return in.ExpectContains
	}
	return in.ExpectAbsent
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// encodedRedactForms returns the decodable spellings of
// a redact value (base64 family, hex, percent-encoding)
// that differ from the value itself.
func encodedRedactForms(v string) []string {
	if len(v) < oracle.MinPrivateValueLen {
		return nil
	}
	forms := []string{
		base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawStdEncoding.EncodeToString([]byte(v)),
		base64.URLEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)),
		hex.EncodeToString([]byte(v)),
		strings.ToUpper(hex.EncodeToString([]byte(v))),
		url.QueryEscape(v),
		url.PathEscape(v),
	}
	out := forms[:0]
	for _, form := range forms {
		if form != "" && form != v && !containsString(out, form) {
			out = append(out, form)
		}
	}
	return out
}

// validate refuses, before any traffic, every input
// shape that cannot yield deterministic proof or that
// would break the safety contract.
func (in Input) validate() error {
	if in.Engine == nil {
		return fmt.Errorf("%w: engine is required", ErrInvalidInput)
	}
	if proofcontract.FoldIdentityLabel(in.Admin.Label) == "" ||
		proofcontract.FoldIdentityLabel(in.Low.Label) == "" ||
		proofcontract.FoldIdentityLabel(in.Admin.Label) ==
			proofcontract.FoldIdentityLabel(in.Low.Label) {
		return fmt.Errorf("%w: admin and low-privilege identities must be distinct named identities", ErrInvalidInput)
	}
	for _, label := range []string{in.Admin.Label, in.Low.Label} {
		if strings.TrimSpace(label) != label ||
			strings.ContainsFunc(label, func(r rune) bool {
				return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
			}) {
			return fmt.Errorf("%w: identity label %q is padded or carries control/format characters", ErrInvalidInput, label)
		}
	}
	if sharedCredential(in.Admin, in.Low) {
		return fmt.Errorf("%w: admin and low-privilege identities carry the same credential; replaying the admin credential as the low identity would manufacture proof", ErrInvalidInput)
	}
	for _, label := range []string{in.Admin.Label, in.Low.Label} {
		// Case variants collide with the synthetic leg
		// labels in reports just as surely as exact ones,
		// and so do fullwidth/lookalike spellings of them
		// (review 2026-12-28: "ｕnauthenticated" read as
		// the synthetic control leg in every report).
		if proofcontract.FoldIdentityLabel(label) ==
			proofcontract.FoldIdentityLabel(UnauthenticatedLabel) ||
			proofcontract.FoldIdentityLabel(label) ==
				proofcontract.FoldIdentityLabel(recordedLabel) {
			return fmt.Errorf("%w: identity label %q is reserved", ErrInvalidInput, label)
		}
	}
	// Declared roles are enforced here so every caller
	// (verify-action, matrix function checks) refuses a
	// mislabelled admin/low pair before traffic.
	// Undeclared roles stay unenforced (backward compat).
	if err := identities.CheckFunctionRoles(in.Admin, in.Low); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidInput, err)
	}
	switch in.method() {
	case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
	default:
		return fmt.Errorf("%w: method %q is not supported", ErrInvalidInput, in.method())
	}
	if strings.TrimSpace(in.Request.URL) == "" {
		return fmt.Errorf("%w: request URL is required", ErrInvalidInput)
	}
	if !replay.NonDestructive(in.method()) && !in.Engine.AllowsWrites() {
		// No URL in the error: it may carry the proof
		// value or other operator secrets in its query.
		return fmt.Errorf("%w: %s action", ErrWritesNotAllowed, in.method())
	}
	if in.Restore != nil {
		rm := strings.ToUpper(strings.TrimSpace(in.Restore.Method))
		if rm == "" {
			rm = "PUT"
		}
		switch rm {
		case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
		default:
			return fmt.Errorf("%w: restore method %q is not supported", ErrInvalidInput, rm)
		}
		if strings.TrimSpace(in.Restore.URL) == "" {
			return fmt.Errorf("%w: restore URL is required", ErrInvalidInput)
		}
		if !replay.NonDestructive(rm) && !in.Engine.AllowsWrites() {
			return fmt.Errorf("%w: restore %s", ErrWritesNotAllowed, rm)
		}
		if !in.stateMode() {
			return fmt.Errorf("%w: restore requires a verify URL so cleanup can be read-back verified", ErrInvalidInput)
		}
		for _, h := range in.Restore.RequestHeaders {
			if h.Present && authShaped(h.Name) {
				return fmt.Errorf("%w: recorded restore header %q carries auth material; identities supply auth, recorded requests must not", ErrInvalidInput, h.Name)
			}
		}
	}
	for _, h := range in.Request.RequestHeaders {
		if h.Present && authShaped(h.Name) {
			return fmt.Errorf("%w: recorded header %q carries auth material; identities supply auth, recorded requests must not", ErrInvalidInput, h.Name)
		}
		if h.Present && methodOverrideHeader(h.Name) {
			// The engine drops recorded override headers,
			// so the wire verb would silently differ from
			// what the recording claims; refuse rather
			// than bind a method nobody invoked as such.
			return fmt.Errorf("%w: recorded header %q is a method-override header; record the real method instead", ErrInvalidInput, h.Name)
		}
	}
	// A method-override header in identity material is
	// sent verbatim and can turn one identity's leg into
	// a different function than the baseline proved and
	// the bound confirmation attests (in.method()). The
	// effective verb must be the recorded method on
	// every leg, so override material is refused on
	// either identity before any traffic (review
	// 2026-12-24).
	for _, id := range []models.Identity{in.Admin, in.Low} {
		for name := range id.AuthHeaders {
			if methodOverrideHeader(name) {
				return fmt.Errorf("%w: identity %q carries method-override header %q; the effective method would differ from the recorded %s function being bound", ErrInvalidInput, id.Label, name, in.method())
			}
		}
	}
	// An _method / method_override tunnel naming a
	// different verb is the same hole in the recorded
	// request itself: every leg would invoke the
	// tunnelled function while the binder attests
	// in.method(), and a non-destructive outer verb
	// would earn a cache-busted fresh leg for a
	// tunnelled write. Record the real method instead.
	if verb := methodTunnelVerb(in.Request.URL, in.Request.RequestBody, in.method()); verb != "" {
		return fmt.Errorf("%w: recorded request tunnels method %s via _method/method_override; record the real method instead of %s so the bound function is the invoked function", ErrInvalidInput, verb, in.method())
	}
	// The verify/restore legs invoke functions too, and
	// state mode runs with writes opted in, so the
	// engine's write gate does not cover them: a GET
	// admin read-back carrying ?_method=DELETE is a
	// destructive function wearing a read-back's name,
	// and a restore tunnelling a different verb resets
	// (or destroys) something other than the recorded
	// restore function. Same refusal as the action leg
	// (review 2026-12-24, lane V).
	if verb := methodTunnelVerb(in.VerifyURL, "", "GET"); verb != "" {
		return fmt.Errorf("%w: verify URL tunnels method %s via _method/method_override; the admin read-back must invoke the GET function it names", ErrInvalidInput, verb)
	}
	if in.Restore != nil {
		rm := strings.ToUpper(strings.TrimSpace(in.Restore.Method))
		if rm == "" {
			rm = "PUT"
		}
		if verb := methodTunnelVerb(in.Restore.URL, in.Restore.RequestBody, rm); verb != "" {
			return fmt.Errorf("%w: restore request tunnels method %s via _method/method_override; record the real restore method instead of %s", ErrInvalidInput, verb, rm)
		}
		for _, h := range in.Restore.RequestHeaders {
			if h.Present && methodOverrideHeader(h.Name) {
				return fmt.Errorf("%w: recorded restore header %q is a method-override header; record the real restore method instead", ErrInvalidInput, h.Name)
			}
		}
	}
	// GraphQL mutation carriers on legs bound as reads
	// (2026-12-26): ?query=mutation{...} on the admin
	// verify URL, a GET action or a GET restore executes a
	// mutation while the verdict binds a read function and
	// no write opt-in is earned. A provable single query
	// document stays allowed; a mutation/persisted carrier
	// must be recorded as the state-changing function it is.
	if graphqlMutationCarrier(in.VerifyURL, "") {
		return fmt.Errorf("%w: verify URL carries a GraphQL mutation/persisted-operation carrier; the admin read-back must invoke the GET read it names", ErrInvalidInput)
	}
	if replay.NonDestructive(in.method()) &&
		graphqlMutationCarrier(in.Request.URL, in.Request.RequestBody) {
		return fmt.Errorf("%w: recorded %s request carries a GraphQL mutation/persisted-operation carrier; record the real state-changing method instead of %s so the bound function is the invoked function", ErrInvalidInput, in.method(), in.method())
	}
	if in.Restore != nil {
		rm := strings.ToUpper(strings.TrimSpace(in.Restore.Method))
		if rm == "" {
			rm = "PUT"
		}
		if replay.NonDestructive(rm) &&
			graphqlMutationCarrier(in.Restore.URL, in.Restore.RequestBody) {
			return fmt.Errorf("%w: recorded %s restore carries a GraphQL mutation/persisted-operation carrier; record the real restore method instead of %s", ErrInvalidInput, rm, rm)
		}
	}
	if in.Marker != "" && !canary.Valid(in.Marker) {
		return fmt.Errorf("%w: marker is not a well-formed canary marker", ErrInvalidInput)
	}
	if in.Marker != "" && in.ExpectContains != "" {
		return fmt.Errorf("%w: supply a canary marker or an expected private value, not both", ErrInvalidInput)
	}
	if in.ExpectContains != "" && in.ExpectAbsent != "" {
		return fmt.Errorf("%w: supply --expect-contains or --expect-absent, not both", ErrInvalidInput)
	}
	if in.Marker != "" && in.ExpectAbsent != "" {
		return fmt.Errorf("%w: supply a canary marker or an expected-absent value, not both", ErrInvalidInput)
	}
	for name, v := range map[string]string{"expect-contains": in.ExpectContains, "expect-absent": in.ExpectAbsent} {
		// The floor counts the trimmed value: an
		// all-whitespace value (or a short core padded
		// with spaces) collides with ordinary formatting
		// exactly like a short one — pretty-printed admin
		// and low bodies share indentation a compact
		// control body may lack (review 2026-12-23;
		// planlint already refused this shape).
		if v != "" && utf8.RuneCountInString(strings.TrimSpace(v)) < oracle.MinPrivateValueLen {
			return fmt.Errorf("%w: %s value is shorter than %d non-whitespace characters; short or whitespace values collide with ordinary content and prove nothing", ErrInvalidInput, name, oracle.MinPrivateValueLen)
		}
	}
	if in.ExpectAbsent != "" && !in.stateMode() {
		return fmt.Errorf("%w: expect-absent is a state effect and requires a verify URL", ErrInvalidInput)
	}
	if in.stateMode() && in.fixedProof() == "" && !in.templated() {
		return fmt.Errorf("%w: verify URL needs an effect expectation (canary marker, expect-contains, expect-absent, or {{marker}} templating); a bare state hash change is not deterministic proof", ErrInvalidInput)
	}
	if in.stateMode() && !in.templatedProof() && in.Restore == nil {
		return fmt.Errorf("%w: a fixed state effect requires a restore leg: the admin baseline would cause the effect first and the low-privilege leg could never be attributed; supply restore, or template {{marker}} so each leg plants a fresh canary", ErrInvalidInput)
	}
	if !in.stateMode() {
		if in.templated() && in.fixedProof() == "" {
			return fmt.Errorf("%w: {{marker}} templating puts the marker in the request, so a response echo proves nothing; supply a verify URL for state proof", ErrInvalidInput)
		}
		if proof := in.fixedProof(); proof != "" && proofInRequest(in.Request, proof) {
			return fmt.Errorf("%w: proof value appears in the recorded request; a response match would be reflection, not proof", ErrInvalidInput)
		}
	}
	// The recorded request URL is replayed verbatim as
	// admin, low and unauthenticated: credential material
	// riding in it (userinfo, a token/api-key/signature
	// query or matrix parameter) would present the
	// admin's credential on every leg and manufacture
	// proof. A {{marker}} value is the canary plant, not
	// a credential, and stays allowed.
	if err := recordedURLCredential(in.Request.URL); err != nil {
		return err
	}
	// Review 2026-12-27: verify/restore URLs and every
	// recorded body get the same credential bar.
	for _, u := range []string{in.VerifyURL} {
		if u != "" {
			if err := recordedURLCredential(u); err != nil {
				return err
			}
		}
	}
	if in.Restore != nil {
		if err := recordedURLCredential(in.Restore.URL); err != nil {
			return err
		}
		if bodyCarriesCredential(in.Restore.RequestBody) {
			return fmt.Errorf("%w: recorded restore body carries credential material; identities supply auth", ErrInvalidInput)
		}
	}
	if bodyCarriesCredential(in.Request.RequestBody) {
		return fmt.Errorf("%w: recorded request body carries credential material; identities supply auth", ErrInvalidInput)
	}
	// Scope pre-check for every leg URL, before traffic.
	urls := []string{in.Request.URL}
	if in.VerifyURL != "" {
		urls = append(urls, in.VerifyURL)
	}
	if in.Restore != nil {
		urls = append(urls, in.Restore.URL)
	}
	for _, u := range urls {
		if err := in.Engine.CheckScope(strings.ReplaceAll(u, "{{marker}}", "b0la-marker")); err != nil {
			return err
		}
	}
	return nil
}

// recordedURLCredential refuses a recorded request URL
// carrying credential material. Parameter names are
// judged by authShaped; values are never echoed.
func recordedURLCredential(raw string) error {
	u, err := url.Parse(strings.ReplaceAll(raw, "{{marker}}", "b0la-marker"))
	if err != nil {
		return nil // scope pre-check reports the bad URL
	}
	if u.User != nil {
		return fmt.Errorf("%w: recorded request URL carries userinfo credentials; identities supply auth, the recorded URL must not", ErrInvalidInput)
	}
	for name, values := range u.Query() {
		// Double-encoded names (%2574oken) decode
		// once in Query(); judge the spelling a
		// second decoding reveals too (review
		// 2026-12-28 second pass).
		name = queryUnescapeRepeated(name)
		if !authShaped(name) {
			continue
		}
		for _, v := range values {
			if v != "" && queryUnescapeRepeated(v) != "b0la-marker" {
				return fmt.Errorf("%w: recorded request URL query parameter %q carries credential material; identities supply auth, the recorded URL must not", ErrInvalidInput, name)
			}
		}
	}
	// Matrix parameters (;token=...) ride in the path.
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		for _, param := range strings.Split(seg, ";")[1:] {
			name, value, ok := strings.Cut(param, "=")
			if !ok || value == "" || value == "b0la-marker" {
				continue
			}
			name = queryUnescapeRepeated(name)
			if authShaped(name) {
				return fmt.Errorf("%w: recorded request URL matrix parameter %q carries credential material; identities supply auth, the recorded URL must not", ErrInvalidInput, name)
			}
		}
	}
	return nil
}

// methodOverrideHeader names headers that turn the
// recorded verb into a different effective verb on
// servers honouring them (mirrors the replay engine's
// list; separator spellings fold like the engine's
// header-name normalisation).
func methodOverrideHeader(name string) bool {
	n := strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(strings.TrimSpace(name)))
	switch n {
	case "x-http-method-override", "x-method-override",
		"x-original-method", "x-http-method", "x-method",
		"-method":
		return true
	}
	return false
}

// Tunnel names other frameworks honour beside _method /
// method_override (2026-12-26): the override header names
// sent as form/JSON fields, and http_method_override. The
// array spelling ({"_method":["DELETE"]}) counts too.
var jsonMethodTunnelRe = regexp.MustCompile(
	`(?i)["'](_method|method_override|http_method_override|x-http-method-override|x-method-override)["']\s*:\s*(?:\[\s*)?["']([^"']*)["']`)

func tunnelName(name string) bool {
	for _, known := range []string{
		"_method", "method_override", "http_method_override",
		"x-http-method-override", "x-method-override",
	} {
		if strings.EqualFold(name, known) {
			return true
		}
	}
	return false
}

// methodTunnelVerb returns the first non-empty verb an
// _method / method_override tunnel names in the recorded
// URL (query or matrix parameter) or body (form field or
// JSON field) that differs from the recorded method, or
// "" when every tunnelled verb is the recorded method
// itself. Every occurrence is scanned: frameworks
// disagree on first-vs-last duplicate wins, so a
// same-verb first spelling must not hide a later
// different verb.
func methodTunnelVerb(rawURL, body, recordedMethod string) string {
	var verbs []string
	// Matrix parameters in the path (/x;_method=DELETE)
	// tunnel like the query spelling. The fragment is
	// never sent, so it is excluded from both scans.
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			verbs = append(verbs, tunnelVerbsIn(seg[i+1:])...)
		}
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		q := rawURL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		verbs = append(verbs, tunnelVerbsIn(q)...)
	}
	verbs = append(verbs, tunnelVerbsIn(body)...)
	for _, m := range jsonMethodTunnelRe.FindAllStringSubmatch(decodeUnicodeEscapes(body), -1) {
		if v := strings.ToUpper(strings.TrimSpace(m[2])); v != "" {
			verbs = append(verbs, v)
		}
	}
	for _, v := range verbs {
		if v != recordedMethod {
			return v
		}
	}
	return ""
}

// graphqlMutationCarrier reports whether a leg bound as a
// read carries a GraphQL operation that is not provably a
// single query: a query/mutation/extensions/persisted
// carrier in the URL query, a matrix parameter or a form
// body, or a GraphQL-shaped JSON body that is not a single
// query envelope. Duplicate carriers refuse (servers
// disagree on first-vs-last wins).
func graphqlMutationCarrier(rawURL, body string) bool {
	if trimmed := strings.TrimSpace(body); trimmed != "" &&
		readbody.IsGraphQLShaped(trimmed) &&
		!readbody.IsGraphQLQueryBody(trimmed) {
		return true
	}
	var pairs []string
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			pairs = append(pairs, seg[i+1:])
		}
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		q := rawURL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		pairs = append(pairs, q)
	}
	if trimmed := strings.TrimSpace(body); trimmed != "" &&
		trimmed[0] != '{' && trimmed[0] != '[' {
		pairs = append(pairs, body)
	}
	var docs, opNames []string
	for _, list := range pairs {
		for _, pair := range strings.FieldsFunc(list, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, hasValue := strings.Cut(pair, "=")
			if !hasValue {
				continue
			}
			name = queryUnescapeRepeated(name)
			value = queryUnescapeRepeated(value)
			switch strings.ToLower(strings.TrimSpace(strings.SplitN(name, "[", 2)[0])) {
			case "query":
				docs = append(docs, value)
			case "operationname":
				opNames = append(opNames, value)
			case "mutation", "extensions", "doc_id", "docid",
				"documentid", "document_id", "persistedquery":
				return true
			}
		}
	}
	if len(docs) == 0 {
		return len(opNames) > 0
	}
	if len(docs) > 1 || len(opNames) > 1 {
		return true
	}
	env := map[string]string{"query": docs[0]}
	if len(opNames) == 1 {
		env["operationName"] = opNames[0]
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return true
	}
	return !readbody.IsGraphQLQueryBody(string(raw))
}

// tunnelVerbsIn extracts _method / method_override verbs
// from one &- or ;-separated pair list (query, matrix or
// form body). Names are percent-decoded, bracketed
// spellings (_method[]) count, and matching is
// case-insensitive.
func tunnelVerbsIn(pairs string) []string {
	var out []string
	for _, pair := range strings.FieldsFunc(pairs, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name = queryUnescapeRepeated(name)
		name = strings.TrimSpace(name)
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		if !tunnelName(name) {
			continue
		}
		value = queryUnescapeRepeated(value)
		if v := strings.ToUpper(strings.TrimSpace(value)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// foldAuthName folds a credential-bearing name to what
// a reader (or a lenient backend) sees: invisible
// format/combining characters dropped, fullwidth ASCII
// folded. Review 2026-12-28: "?ｔoken=" and
// "?tok\u200ben=" in a recorded URL carried the admin
// credential past the recorded-URL check proofcontract
// had already bound in pack URLs.
func foldAuthName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		switch {
		case r >= 'ａ' && r <= 'ｚ':
			r = 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			r = 'a' + (r - 'Ａ')
		case r >= '０' && r <= '９':
			r = '0' + (r - '０')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// authShaped matches credential-bearing header names by
// whole segment, so "author"/"secretary" stay ordinary
// while x_api_key, x-password and x-credential count.
// Bracketed/nested spellings (token[], user[password])
// and camel-glued key compounds (AccessKey, SigningKey)
// count too (review 2026-12-28); metadata compounds
// (token_type, password_hint) name no credential.
func authShaped(name string) bool {
	folded := foldAuthName(name)
	n := strings.ToLower(folded)
	switch strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(n) {
	case "token_type", "password_hint", "auth_type",
		"credential_type", "session_type":
		return false
	}
	if parts := strings.FieldsFunc(folded, func(r rune) bool {
		return r == '[' || r == ']'
	}); len(parts) > 1 || (len(parts) == 1 && parts[0] != folded) {
		for _, part := range parts {
			if authShaped(part) {
				return true
			}
		}
		return false
	}
	switch n {
	case "authorization", "cookie", "set-cookie", "proxy-authorization", "bearer",
		// Identity-assertion headers (mirrors the replay
		// engine's strip list): a recorded X-Forwarded-User
		// replayed as the low identity, or the same value
		// supplied by both identities, manufactures proof
		// on any backend that trusts the assertion.
		"x-forwarded-user", "x-remote-user", "remote-user",
		"x-user", "x-user-id", "x-user-email",
		"x-authenticated-user", "x-original-user",
		"x-forwarded-email", "x-forwarded-preferred-username",
		"x-forwarded-groups", "x-forwarded-roles",
		"x-remote-groups", "x-remote-email", "remote-groups",
		"remote-email", "x-groups", "x-roles",
		"x-auth-request-user", "x-auth-request-email",
		"x-auth-request-groups", "x-on-behalf-of",
		"x-impersonate", "x-impersonation":
		return true
	}
	segments := strings.FieldsFunc(n, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	})
	for i, seg := range segments {
		switch seg {
		case "token", "secret", "session", "auth", "apikey",
			"password", "passwd", "credential", "credentials",
			"cookie", "authorization", "bearer",
			// Identity/role material replay would send
			// verbatim: an admin recording's X-Role or
			// X-JWT replayed as the low identity
			// manufactures function-level proof.
			"jwt", "signature", "otp", "private", "key",
			"role", "roles", "identity", "principal",
			"passphrase", "pwd", "passcode", "pass",
			"csrf", "xsrf", "oauth", "oidc", "saml",
			"hmac", "totp", "mfa", "digest", "assertion",
			"authenticate", "authentication", "authorisation",
			"sid", "sess", "sig", "impersonate", "behalf":
			return true
		case "api":
			if i+1 < len(segments) && segments[i+1] == "key" {
				return true
			}
		default:
			// Glued compounds: sessionid, accesstoken, xapikey.
			if strings.HasPrefix(seg, "session") ||
				strings.HasSuffix(seg, "token") ||
				strings.Contains(seg, "apikey") {
				return true
			}
			// Camel-glued compounds lower-case to one
			// segment: secretKey, passwordHash,
			// credentialValue, tokenValue, authHeader.
			// The remainder must be a credential-shaped
			// suffix word, so author/secretary/tokenizer
			// stay ordinary. Suffix compounds
			// (userPassword, adminRole) count too, with
			// a narrower keyword set (obsession/monkey
			// must not match session/key).
			for _, kw := range []string{
				"secret", "password", "credential", "credentials",
				"token", "auth", "bearer", "private", "role",
				"jwt", "otp", "passphrase", "key",
			} {
				if strings.HasPrefix(seg, kw) {
					switch seg[len(kw):] {
					case "key", "token", "value", "hash", "header",
						"id", "code", "s", "cookie", "name":
						return true
					}
				}
			}
			for _, kw := range []string{
				"password", "credential", "credentials",
				"secret", "role", "auth", "jwt", "passphrase",
			} {
				if len(seg) > len(kw) && strings.HasSuffix(seg, kw) {
					return true
				}
			}
		}
	}
	// Camel-glued compounds split into words before the
	// segment logic lower-cases them away: AccessKey,
	// SigningKey and awsSecretAccessKey name the key
	// they carry, while authorId / secretaryId /
	// tokenizerConfig / keyboard stay ordinary words.
	for _, seg := range strings.FieldsFunc(folded, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	}) {
		words := camelWords(seg)
		if len(words) < 2 {
			continue
		}
		for _, word := range words {
			switch strings.ToLower(word) {
			case "token", "secret", "session", "auth", "apikey",
				"password", "passwd", "credential", "credentials",
				"cookie", "authorization", "bearer", "jwt",
				"signature", "otp", "private", "key", "role",
				"roles", "identity", "principal", "passphrase",
				"pwd", "passcode", "csrf", "xsrf", "oauth",
				"oidc", "saml", "hmac", "totp", "mfa", "sid",
				"sess", "sig", "impersonate", "behalf":
				return true
			}
		}
	}
	return false
}

// camelWords splits one name segment on camelCase humps
// (accessKey -> access, Key; APIKey -> API, Key).
func camelWords(seg string) []string {
	runes := []rune(seg)
	var words []string
	start := 0
	for i := 1; i < len(runes); i++ {
		if !unicode.IsUpper(runes[i]) {
			continue
		}
		prev := runes[i-1]
		nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
			(unicode.IsUpper(prev) && nextLower) {
			words = append(words, string(runes[start:i]))
			start = i
		}
	}
	return append(words, string(runes[start:]))
}

// stripAuthScheme removes a leading auth scheme word
// (Bearer/Basic/Token, any case) so the same underlying
// credential spelled under different schemes compares
// equal. Returns v unchanged when no scheme is present.
func stripAuthScheme(v string) string {
	for _, scheme := range []string{"bearer", "basic", "token"} {
		if len(v) > len(scheme) && strings.EqualFold(v[:len(scheme)], scheme) {
			rest := v[len(scheme):]
			if rest[0] == ' ' || rest[0] == '\t' || rest[0] == ':' {
				return strings.TrimSpace(strings.TrimLeft(rest, " \t:"))
			}
		}
	}
	return v
}

// credentialValues collects an identity's credential
// values, normalised (trimmed, surrounding quotes and
// auth scheme stripped), from auth-shaped headers and
// cookies. Both spellings are kept so an exact match
// under any scheme still collides. With includeNonAuth
// every header value is collected too, so a credential
// one side declares under an auth name still collides
// when the other side carries the same value under an
// innocuous name (review 2026-12-23).
func credentialValues(id models.Identity, includeNonAuth bool) map[string]bool {
	out := map[string]bool{}
	var add func(v string)
	add = func(v string) {
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
		if v == "" {
			return
		}
		// Every spelling of the same credential must
		// collide: scheme word (any whitespace), cookie
		// attributes, name=value cookie form, percent
		// encoding, base64 padding, and a Basic payload
		// against its decoded user:password form.
		variants := []string{v, stripAuthScheme(v)}
		if i := strings.Index(variants[1], ";"); i >= 0 {
			variants = append(variants, strings.TrimSpace(variants[1][:i]))
		}
		for _, base := range append([]string{}, variants...) {
			if _, after, ok := strings.Cut(base, "="); ok && after != "" {
				variants = append(variants, strings.TrimSpace(after))
			}
			if un, err := url.PathUnescape(base); err == nil && un != base {
				variants = append(variants, un)
			}
			if trimmed := strings.TrimRight(base, "="); trimmed != base && trimmed != "" {
				variants = append(variants, trimmed)
			}
		}
		if len(v) > 5 && strings.EqualFold(v[:5], "basic") {
			payload := stripAuthScheme(v)
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.RawStdEncoding,
				base64.URLEncoding, base64.RawURLEncoding,
			} {
				if decoded, err := enc.DecodeString(payload); err == nil && len(decoded) > 0 {
					variants = append(variants, string(decoded))
				}
			}
		}
		for _, variant := range variants {
			variant = strings.TrimSpace(strings.Trim(variant, "\""))
			if variant != "" {
				out[variant] = true
			}
		}
		// Cookie-pair spelling: "theme=dark; session=x"
		// presents session=x among the pairs (lane K
		// wave2, 2026-12-30: stateverify already split
		// pairs, this copy did not).
		if strings.Contains(v, ";") {
			for _, pair := range strings.Split(v, ";") {
				if _, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && value != "" {
					add(value)
				}
			}
		}
	}
	for name, value := range id.AuthHeaders {
		if includeNonAuth || authShaped(name) {
			add(value)
		}
	}
	for _, value := range id.Cookies {
		add(value)
	}
	return out
}

// sharedCredential reports whether both identities
// present the same credential value, in any Bearer
// spelling: the "low-privilege" replay would really
// be the admin, manufacturing proof. A value one side
// carries under an auth-shaped name (or as a cookie)
// counts as a credential wherever the other side
// carries it, including under an innocuous header name
// a backend might read as auth. A value both sides
// carry only under non-auth names (a tenant selector)
// does not count.
func sharedCredential(a, b models.Identity) bool {
	aAuth, bAuth := credentialValues(a, false), credentialValues(b, false)
	aAll, bAll := credentialValues(a, true), credentialValues(b, true)
	for v := range aAuth {
		if bAll[v] {
			return true
		}
	}
	for v := range bAuth {
		if aAll[v] {
			return true
		}
	}
	return false
}

// proofInRequest reports whether the proof value rides in
// the recorded request in a form a server could echo back:
// verbatim in URL/body/header values, percent-encoded
// (once or twice) in the URL, or JSON-escaped /
// unicode-escaped in the body.
func proofInRequest(req models.Exchange, proof string) bool {
	variants := []string{proof, url.QueryEscape(proof), url.PathEscape(proof),
		url.QueryEscape(url.QueryEscape(proof))}
	if raw, err := json.Marshal(proof); err == nil && len(raw) >= 2 {
		escaped := string(raw[1 : len(raw)-1])
		variants = append(variants, escaped,
			// JSON also allows escaping the slash, which
			// Marshal never emits.
			strings.ReplaceAll(escaped, "/", `\/`))
	}
	for _, v := range variants {
		if v != "" && (strings.Contains(req.URL, v) ||
			strings.Contains(req.RequestBody, v)) {
			return true
		}
	}
	// Decoded forms: percent-decoding (twice) and JSON
	// unicode-escape decoding must not hide the value.
	for _, text := range []string{req.URL, req.RequestBody} {
		decoded := text
		for i := 0; i < 2; i++ {
			if un, err := url.PathUnescape(decoded); err == nil {
				decoded = un
			}
			if strings.Contains(decoded, proof) {
				return true
			}
		}
		if strings.Contains(decodeUnicodeEscapes(text), proof) {
			return true
		}
		if strings.Contains(strings.ReplaceAll(text, `\/`, "/"), proof) {
			return true
		}
	}
	for _, h := range req.RequestHeaders {
		if !h.Present {
			continue
		}
		// Header values and names get the same variant
		// and decoded-form checks as URL/body: an encoded
		// proof in a header echoes just as well.
		for _, text := range []string{h.Value, h.Name} {
			for _, v := range variants {
				if v != "" && strings.Contains(text, v) {
					return true
				}
			}
			decoded := text
			for i := 0; i < 2; i++ {
				if un, err := url.PathUnescape(decoded); err == nil {
					decoded = un
				}
				if strings.Contains(decoded, proof) {
					return true
				}
			}
			if strings.Contains(decodeUnicodeEscapes(text), proof) {
				return true
			}
			if strings.Contains(strings.ReplaceAll(text, `\/`, "/"), proof) {
				return true
			}
		}
	}
	return false
}

// queryUnescapeRepeated percent-decodes until the
// spelling stabilises, bounded (review 2026-12-28
// second pass): %2574oken folds to token, the name a
// second decoding reveals. A malformed escape stops
// the walk with the last good spelling.
func queryUnescapeRepeated(s string) string {
	for round := 0; round < 4; round++ {
		un, err := url.QueryUnescape(s)
		if err != nil || un == s {
			return s
		}
		s = un
	}
	return s
}

// pctDecodeScan percent-decodes valid %XX escapes for
// scanning only, leaving invalid ones untouched so one
// stray % cannot hide an encoded field elsewhere.
func pctDecodeScan(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	hexVal := func(c byte) (int, bool) {
		switch {
		case '0' <= c && c <= '9':
			return int(c - '0'), true
		case 'a' <= c && c <= 'f':
			return int(c-'a') + 10, true
		case 'A' <= c && c <= 'F':
			return int(c-'A') + 10, true
		}
		return 0, false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexVal(s[i+1]); ok1 {
				if lo, ok2 := hexVal(s[i+2]); ok2 {
					b.WriteByte(byte(hi<<4 | lo))
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeUnicodeEscapes resolves JSON \uXXXX escapes
// (including surrogate pairs) so an escaped proof
// value cannot hide in a recorded body. Decoding is
// layered and repeated, bounded (review 2026-12-28
// second pass): a double-escaped key first becomes
// the single-escaped spelling, then the plain name —
// what a second decoding reveals.
func decodeUnicodeEscapes(s string) string {
	for round := 0; round < 4; round++ {
		decoded := decodeUnicodeEscapesOnce(s)
		if decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

func decodeUnicodeEscapesOnce(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '\\' {
			b.WriteByte('\\')
			i += 2
			continue
		}
		if s[i] == '\\' && i+6 <= len(s) && s[i+1] == 'u' {
			if r, ok := parseHex4(s[i+2 : i+6]); ok {
				i += 6
				if r >= 0xd800 && r <= 0xdbff && i+6 <= len(s) &&
					s[i] == '\\' && s[i+1] == 'u' {
					if lo, ok := parseHex4(s[i+2 : i+6]); ok &&
						lo >= 0xdc00 && lo <= 0xdfff {
						r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
						i += 6
					}
				}
				b.WriteRune(rune(r))
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func parseHex4(s string) (int, bool) {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		var d int
		switch {
		case '0' <= c && c <= '9':
			d = int(c - '0')
		case 'a' <= c && c <= 'f':
			d = int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			d = int(c-'A') + 10
		default:
			return 0, false
		}
		n = n*16 + d
	}
	return n, true
}

// probe carries the mutable run state.
type probe struct {
	in        Input
	res       Result
	cleanupOK bool
	cleanup   []string
}

func (p *probe) redact(s string) string {
	s = replay.MaskCanaries(s)
	// Longest first: a short redact value that is a
	// substring of a longer proof must not break the
	// longer mask and leak its remainder.
	values := append([]string{}, p.res.RedactValues...)
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	for _, v := range values {
		if v != "" {
			s = strings.ReplaceAll(s, v, "proof-sha256:"+hashOf(v))
			// Escaped spellings are the same secret: a
			// server echoing the proof with JSON
			// unicode escapes (admin-only\u002dprivate)
			// or HTML entities (&#97;dmin-...) printed
			// it raw in traces (lane K wave2,
			// 2026-12-30). Mask any span that decodes
			// to the value rune by rune.
			if len(v) >= 4 {
				s = maskEscapedValue(s, v, "proof-sha256:"+hashOf(v))
			}
		}
	}
	return s
}

// maskEscapedValue replaces every span of s that spells
// v with any mix of literal runes, JSON escapes
// (\uXXXX, \/, \"), and HTML entities (&#NNN;,
// &#xHH;, common named entities).
func maskEscapedValue(s, v, mask string) string {
	runes := []rune(v)
	var out strings.Builder
	for i := 0; i < len(s); {
		if end, ok := matchEscapedValue(s, i, runes); ok {
			out.WriteString(mask)
			i = end
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func matchEscapedValue(s string, start int, runes []rune) (int, bool) {
	i := start
	escaped := false
	for _, want := range runes {
		n, wasEscaped, ok := matchEscapedRune(s, i, want)
		if !ok {
			return 0, false
		}
		escaped = escaped || wasEscaped
		i = n
	}
	// A purely literal match was already masked by the
	// exact replacer; requiring an escape somewhere
	// keeps this scanner from re-masking mask text.
	if !escaped {
		return 0, false
	}
	return i, true
}

var namedEntities = map[string]rune{
	"&amp;": '&', "&lt;": '<', "&gt;": '>', "&quot;": '"',
	"&apos;": '\'', "&sol;": '/', "&hyphen;": '-',
	"&period;": '.', "&lowbar;": '_', "&equals;": '=',
	"&colon;": ':', "&semi;": ';', "&commat;": '@',
	"&plus;": '+', "&num;": '#', "&percnt;": '%',
}

func matchEscapedRune(s string, i int, want rune) (int, bool, bool) {
	if i >= len(s) {
		return i, false, false
	}
	// JSON unicode escape.
	if s[i] == '\\' && i+6 <= len(s) && s[i+1] == 'u' {
		if r, ok := parseHex4(s[i+2 : i+6]); ok && rune(r) == want {
			return i + 6, true, true
		}
	}
	// JSON punctuation escape (\/, \", \\).
	if s[i] == '\\' && i+2 <= len(s) && rune(s[i+1]) == want {
		return i + 2, true, true
	}
	// HTML numeric entity, decimal or hex.
	if s[i] == '&' && i+2 < len(s) && s[i+1] == '#' {
		j := i + 2
		base := 10
		if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
			base = 16
			j++
		}
		start := j
		n := 0
		for j < len(s) {
			c := s[j]
			var d int
			switch {
			case '0' <= c && c <= '9':
				d = int(c - '0')
			case base == 16 && 'a' <= c && c <= 'f':
				d = int(c-'a') + 10
			case base == 16 && 'A' <= c && c <= 'F':
				d = int(c-'A') + 10
			default:
				goto entityDone
			}
			n = n*base + d
			j++
		}
	entityDone:
		if j > start && j < len(s) && s[j] == ';' && rune(n) == want {
			return j + 1, true, true
		}
	}
	// HTML named entity.
	if s[i] == '&' {
		if semi := strings.IndexByte(s[i:min(len(s), i+12)], ';'); semi > 0 {
			if r, ok := namedEntities[s[i:i+semi+1]]; ok && r == want {
				return i + semi + 1, true, true
			}
		}
	}
	// Literal rune.
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == want {
		return i + size, false, true
	}
	return i, false, false
}

func (p *probe) addLeg(name, identity string, res replay.Result, proof string) {
	p.res.Legs = append(p.res.Legs, Leg{
		Name: name, Identity: identity, Result: res,
		ProofPresent: proof, Trace: p.traceOf(res),
	})
}

func (p *probe) traceOf(res replay.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s -> %d\n", res.Trace.Method, p.redact(res.Trace.URL), res.Exchange.Status)
	if res.TransportErr != "" {
		fmt.Fprintf(&b, "transport error: %s\n", p.redact(res.TransportErr))
	}
	names := make([]string, 0, len(res.Trace.RequestHeaders))
	for n := range res.Trace.RequestHeaders {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		value := res.Trace.RequestHeaders[n]
		if authShaped(n) {
			value = "<redacted>"
		}
		// Header names print too: mask proof values in
		// them and fold control/format characters so a
		// hostile name cannot forge a trace line.
		name := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return ' '
			}
			return r
		}, p.redact(n))
		fmt.Fprintf(&b, "> %s: %s\n", name, p.redact(value))
	}
	if res.Trace.RequestBody != "" {
		fmt.Fprintf(&b, "> body: %s\n", truncate(p.redact(res.Trace.RequestBody), 800))
	}
	if res.Trace.ResponseBody != "" {
		fmt.Fprintf(&b, "< body: %s\n", truncate(p.redact(res.Trace.ResponseBody), 800))
	}
	return strings.TrimRight(b.String(), "\n")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.ValidString(s[:n]) {
		n-- // never split a rune at the cut
	}
	return s[:n] + "...[truncated]"
}

func substitute(s, marker string) string {
	if marker == "" {
		return s
	}
	return strings.ReplaceAll(s, "{{marker}}", marker)
}

// foldMarker is substitute's inverse for binding: a
// leg's fresh canary marker folds back to the
// {{marker}} placeholder, so the bound identity is the
// recorded template, not the per-leg proof material.
func foldMarker(s, marker string) string {
	if marker == "" {
		return s
	}
	return strings.ReplaceAll(s, marker, "{{marker}}")
}

// boundBodyHash hashes one leg's actually-sent request
// body for FunctionBoundRun.RequestBodyHash, marker
// folded first (2026-12-25, wave2 lane G). Exact bytes
// otherwise: a re-serialised or swapped-object body
// hashes differently and downgrades in the binder,
// which is the safe direction. The raw body never
// enters any output — only this digest leaves.
func boundBodyHash(body, marker string) string {
	return oracle.RequestBodyHash(foldMarker(body, marker))
}

// runLeg executes one identity's action leg, with admin
// verify read-backs around it in state mode and a
// restore/reset when the effect was achieved.
func (p *probe) runLeg(ctx context.Context, name string, identity models.Identity, fresh bool) (legObs, replay.Result, string, error) {
	in := p.in
	marker := ""
	if in.templated() {
		m, err := canary.Mint()
		if err != nil {
			return legObs{}, replay.Result{}, "", fmt.Errorf("mint canary: %w", err)
		}
		marker = m
		p.res.RedactValues = append(p.res.RedactValues, marker)
	}
	proof := in.fixedProof()
	if in.templatedProof() {
		proof = marker
	}
	obs := legObs{}

	if in.stateMode() {
		// Two agreeing admin reads: a single pre-state
		// read can land before a background effect does,
		// and the effect would then be attributed to
		// this leg's action (lane E; stateverify's
		// stability control is the same shape).
		present, _, _, readable, err := p.verifyPair(ctx, name+" verify (pre)", marker, proof)
		if err != nil {
			return obs, replay.Result{}, marker, err
		}
		if !readable {
			obs.VerifyUnreadable = true
			obs.Skipped = true
			p.cleanupOK = false
			p.cleanup = append(p.cleanup, name+": pre-action verify unreadable or flapping between two admin reads; action not sent, pre-existing state unknown and left untouched")
			return obs, replay.Result{}, marker, nil
		}
		// Pre-state must be the un-effected state:
		// contains-mode starts absent, absent-mode
		// starts present. Anything else cannot be
		// attributed to this leg, so the action is
		// not sent at all.
		if in.ExpectAbsent != "" {
			if !present {
				obs.PreStateWrong, obs.Skipped = true, true
				p.cleanupOK = false
				p.cleanup = append(p.cleanup, name+": pre-state already in the effected state; action not sent, pre-existing state left untouched (manual check)")
				return obs, replay.Result{}, marker, nil
			}
		} else if present {
			obs.PreStateWrong, obs.Skipped = true, true
			p.cleanupOK = false
			p.cleanup = append(p.cleanup, name+": pre-state already shows the effect; action not sent, pre-existing state left untouched (manual check)")
			return obs, replay.Result{}, marker, nil
		}
	}

	req := models.Exchange{
		IdentityLabel:  recordedLabel,
		Method:         in.method(),
		URL:            substitute(in.Request.URL, marker),
		RequestBody:    substitute(in.Request.RequestBody, marker),
		RequestHeaders: in.Request.RequestHeaders,
	}
	var res replay.Result
	var err error
	if fresh {
		res, err = p.in.Engine.ReplayFresh(ctx, req, identity)
	} else {
		res, err = p.in.Engine.Replay(ctx, req, identity)
	}
	if err != nil {
		return obs, replay.Result{}, marker, err
	}
	obs.Status = res.Exchange.Status
	obs.TransportErr = res.TransportErr
	if proof != "" && res.TransportErr == "" && oracle.ValuePresent(res.Exchange.ResponseBody, proof) {
		obs.ProofPresent = true
		// Shared-by-design (lane AL): a proof object
		// declaring itself public or shared with the
		// low-privilege identity legitimises the read
		// however cleanly the value reproduces — the
		// same downgrade oracle.Judge applies on the
		// replay/gql-live read paths. Checked on every
		// leg (admin baseline included: its declaration
		// counts even if the low view strips it),
		// always naming the low identity.
		obs.DeclPublic, obs.DeclShared = oracle.SharingGrantsForNeedle(
			res.Exchange.ResponseBody, proof, p.in.Low.Label)
	}
	proofMark := "-"
	if proof != "" {
		proofMark = "no"
		if obs.ProofPresent {
			proofMark = "yes"
		}
	}
	p.addLeg(name, identity.Label, res, proofMark)

	if in.stateMode() {
		// Two agreeing admin reads: a single post-state
		// read can be a stale replica showing the effect
		// (or its absence) while the state has already
		// moved — resurrection and replica lag flap
		// exactly here (lane E).
		present, first, second, readable, err := p.verifyPair(ctx, name+" verify (post)", marker, proof)
		if err != nil {
			return obs, res, marker, err
		}
		effect := func(p bool) bool {
			if in.ExpectAbsent != "" {
				return !p
			}
			return p
		}
		if !readable {
			obs.VerifyUnreadable = true
			obs.EffectPresent = effect(first) || effect(second)
			// The action was sent but its effect cannot be
			// read back stably: state may be left altered,
			// so cleanup must not report verified. If
			// either read showed the effect, still attempt
			// the restore/reset.
			p.cleanupOK = false
			p.cleanup = append(p.cleanup, name+": post-action verify unreadable or flapping between two admin reads; effect and cleanup state unknown, manual check required")
			if obs.EffectPresent && in.Restore != nil {
				p.restore(ctx, name, marker, proof)
			}
			return obs, res, marker, nil
		}
		obs.EffectPresent = effect(present)
		if obs.EffectPresent {
			p.restore(ctx, name, marker, proof)
		} else if obs.Status == 202 {
			// Async acceptance with no verified effect: the
			// pending effect may still land after the run,
			// so cleanup is not verified (2026-12-26).
			p.cleanupOK = false
			p.cleanup = append(p.cleanup, name+": action accepted asynchronously (202) with no verified effect yet; pending effect may still land, manual check required")
		}
	}
	return obs, res, marker, nil
}

// verifyRead fetches the verify URL as the admin.
func (p *probe) verifyRead(ctx context.Context, name, marker string) (replay.Result, error) {
	req := models.Exchange{
		IdentityLabel: recordedLabel,
		Method:        "GET",
		URL:           substitute(p.in.VerifyURL, marker),
	}
	res, err := p.in.Engine.Replay(ctx, req, p.in.Admin)
	if err != nil {
		return replay.Result{}, err
	}
	proof := p.in.fixedProof()
	if p.in.templatedProof() {
		proof = marker
	}
	present, _ := verifyPresence(res, proof)
	mark := "no"
	if present {
		mark = "yes"
	}
	p.addLeg(name, p.in.Admin.Label, res, mark)
	return res, nil
}

// verifyPair fetches the verify URL twice as the admin
// and reports the agreed presence. readable is false
// when either read is unreadable or the two disagree
// (flapping state: stale replica, resurrection, async
// worker landing mid-verify) — a single read must not
// prove setup, effect or cleanup (lane E, 2026-12-25;
// mirrors stateverify's stability/settle/cleanup pairs).
// first/second carry each read's raw presence so a
// flapping post-state can still trigger a restore
// attempt when either read showed the effect.
func (p *probe) verifyPair(ctx context.Context, name, marker, proof string) (present, first, second, readable bool, err error) {
	one, err := p.verifyRead(ctx, name, marker)
	if err != nil {
		return false, false, false, false, err
	}
	two, err := p.verifyRead(ctx, name+" (re-read)", marker)
	if err != nil {
		return false, false, false, false, err
	}
	first, readableOne := verifyPresence(one, proof)
	second, readableTwo := verifyPresence(two, proof)
	if !readableOne || !readableTwo || first != second {
		return first, first, second, false, nil
	}
	return first, first, second, true, nil
}

// verifyPresence reports whether the proof value is in
// a verify read-back, and whether the read-back can be
// judged at all. A 404 without the value is a readable
// "absent" (object gone); transport errors, 5xx and
// auth refusals against the admin are unreadable.
func verifyPresence(res replay.Result, proof string) (present, readable bool) {
	if res.TransportErr != "" {
		return false, false
	}
	if ambiguousJSONBody(res.Exchange.ResponseBody) {
		// Parser-ambiguous read-back (duplicate keys,
		// trailing data, malformed JSON): the effect
		// value may sit only under a shadowed key a
		// last-wins parser discards, so presence in the
		// raw text proves no state (lane K wave2,
		// 2026-12-30: a refused low action confirmed on
		// {"effect":<value>,"effect":null}).
		return proof != "" && oracle.ValuePresent(res.Exchange.ResponseBody, proof), false
	}
	status := res.Exchange.Status
	present = proof != "" && oracle.ValuePresent(res.Exchange.ResponseBody, proof)
	if status == 202 || status == 204 || status == 205 || status == 206 ||
		status == 207 || status == 208 || status == 226 ||
		oracle.SoftErrorEnvelope(res.Exchange.ResponseBody) ||
		errorShellBody(res.Exchange.ResponseBody) {
		// Partial/async/empty/soft-error read-back proves
		// no absence (lane M): absence in an unreadable
		// shell manufactured an ExpectAbsent effect for a
		// refused delete, twice, into CONFIRMED.
		return present, false
	}
	if present && proofOnlyInSoftDeletedRow(res.Exchange.ResponseBody, proof) {
		// Soft-delete (lane M): the proof value survives
		// only inside a row marked deleted — that is
		// absence, not presence. Counting it present
		// hid every soft-delete effect (and blocked the
		// admin baseline before low traffic was sent).
		present = false
	}
	switch {
	case status >= 200 && status < 300:
		return present, true
	case status == 404 || status == 410:
		// Gone is readable absence — unless the error
		// body itself carries the value (echo), which
		// is present-but-not-served: unreadable.
		return present, !present
	default:
		return present, false
	}
}

// errorShellBody spots read-back shells that prove no
// absence (lane M wave2): a GraphQL errors array, a
// plain-text refusal, or a sign-in page served at 200.
func errorShellBody(body string) bool {
	trimmed := strings.TrimSpace(body)
	lower := strings.ToLower(trimmed)
	switch lower {
	case "forbidden", "unauthorized", "access denied", "not authorized":
		return true
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			if errs, ok := obj["errors"].([]any); ok && len(errs) > 0 {
				return true
			}
		}
	}
	if strings.Contains(lower, "<form") &&
		(strings.Contains(lower, "login") || strings.Contains(lower, "sign in") ||
			strings.Contains(lower, "password")) {
		return true
	}
	return false
}

// proofInString matches a proof value in its encoded
// spellings too (lane M wave2): percent-encoded (once
// or twice) and base64, mirroring oracle.ValuePresent.
func proofInString(str, proof string) bool {
	if strings.Contains(str, proof) {
		return true
	}
	decoded := str
	for i := 0; i < 2; i++ {
		un, err := url.PathUnescape(decoded)
		if err != nil || un == decoded {
			break
		}
		decoded = un
		if strings.Contains(decoded, proof) {
			return true
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if strings.Contains(str, enc.EncodeToString([]byte(proof))) {
			return true
		}
	}
	return false
}

// proofOnlyInSoftDeletedRow reports whether every JSON
// object carrying the proof value is soft-deleted (its
// own deleted_at/is_deleted/status fields, or a deleted
// ancestor wrapper). A live copy anywhere wins; a deleted
// sibling proves nothing.
func proofOnlyInSoftDeletedRow(body, proof string) bool {
	var root any
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(body)))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return false
	}
	live, deleted := false, false
	var walk func(v any, ancestorDeleted bool)
	walk = func(v any, ancestorDeleted bool) {
		switch t := v.(type) {
		case map[string]any:
			own := ancestorDeleted || softDeletedFields(t)
			for key, val := range t {
				hit := proofInString(key, proof)
				switch v := val.(type) {
				case string:
					hit = hit || proofInString(v, proof)
				case json.Number:
					hit = hit || v.String() == proof
				}
				if hit {
					if own {
						deleted = true
					} else {
						live = true
					}
				}
				walk(val, own)
			}
		case []any:
			for _, e := range t {
				walk(e, ancestorDeleted)
			}
		}
	}
	walk(root, false)
	return deleted && !live
}

func softDeletedFields(obj map[string]any) bool {
	for _, k := range []string{"deleted_at", "deletedAt", "deleted_on", "trashed_at", "archived_at", "deleted_by", "deletedBy", "discarded_at", "discardedAt", "removed_at", "removedAt", "archivedAt", "archived_by", "archivedBy"} {
		switch ts := obj[k].(type) {
		case string:
			t := strings.ToLower(strings.TrimSpace(ts))
			if t != "" && t != "0" && t != "null" && t != "none" && t != "false" &&
				!strings.HasPrefix(t, "0001-01-01") && !strings.HasPrefix(t, "1970-01-01") {
				return true
			}
		case float64:
			if ts > 0 {
				return true
			}
		case bool:
			if ts {
				return true
			}
		case json.Number:
			if n, err := ts.Float64(); err == nil && n > 0 {
				return true
			}
		}
	}
	for _, k := range []string{"is_deleted", "isDeleted", "deleted", "is_trashed", "is_archived", "trashed", "discarded", "archived", "isArchived", "isTrashed"} {
		switch t := obj[k].(type) {
		case bool:
			if t {
				return true
			}
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true", "1", "yes", "on":
				return true
			}
		case float64:
			if t > 0 {
				return true
			}
		case json.Number:
			if n, err := t.Float64(); err == nil && n > 0 {
				return true
			}
		}
	}
	for _, k := range []string{"status", "state"} {
		if str, ok := obj[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "deleted", "trashed", "soft_deleted", "soft-deleted", "trash", "archived_deleted", "archived", "removed":
				return true
			}
		}
	}
	return false
}

// ambiguousJSONBody reports whether a JSON-looking body
// is parser-ambiguous: duplicate object keys at any
// depth (unicode-escaped spellings decode to the same
// key), trailing data after the first value, or
// malformed JSON. Plain-text bodies are not JSON and
// stay readable.
func ambiguousJSONBody(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if !consumeJSONValue(dec) {
		return true
	}
	// Anything but whitespace after the first value is
	// trailing data a second parser may read instead.
	rest := strings.TrimSpace(trimmed[dec.InputOffset():])
	return rest != ""
}

func consumeJSONValue(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return true // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false
			}
			key, ok := keyTok.(string)
			if !ok || seen[key] {
				return false
			}
			seen[key] = true
			if !consumeJSONValue(dec) {
				return false
			}
		}
		_, err := dec.Token() // closing }
		return err == nil
	case '[':
		for dec.More() {
			if !consumeJSONValue(dec) {
				return false
			}
		}
		_, err := dec.Token() // closing ]
		return err == nil
	}
	return false
}

// restore resets/cleans up after an effected leg and
// verifies the reset by admin read-back.
func (p *probe) restore(ctx context.Context, legName, marker, proof string) {
	in := p.in
	if in.Restore == nil {
		p.cleanupOK = false
		p.cleanup = append(p.cleanup, legName+": effect left in place, no restore/cleanup supplied")
		return
	}
	rm := strings.ToUpper(strings.TrimSpace(in.Restore.Method))
	if rm == "" {
		rm = "PUT"
	}
	req := models.Exchange{
		IdentityLabel:  recordedLabel,
		Method:         rm,
		URL:            substitute(in.Restore.URL, marker),
		RequestBody:    substitute(in.Restore.RequestBody, marker),
		RequestHeaders: in.Restore.RequestHeaders,
	}
	res, err := in.Engine.Replay(ctx, req, in.Admin)
	if err != nil {
		p.cleanupOK = false
		p.cleanup = append(p.cleanup, legName+": restore refused: "+err.Error())
		return
	}
	p.addLeg(legName+" restore", in.Admin.Label, res, "-")
	// Two agreeing read-backs: one stale read showing the
	// reset while the effect is back (or never left) must
	// not verify cleanup (lane E).
	present, first, second, readable, err := p.verifyPair(ctx, legName+" verify (cleanup)", marker, proof)
	if err != nil {
		p.cleanupOK = false
		p.cleanup = append(p.cleanup, legName+": cleanup verification refused: "+err.Error())
		return
	}
	reset := readable && ((in.ExpectAbsent != "" && present) || (in.ExpectAbsent == "" && !present))
	if !reset {
		p.cleanupOK = false
		p.cleanup = append(p.cleanup, fmt.Sprintf(
			"%s: CLEANUP FAILED, admin read-backs disagree or show no reset after restore (proofPresent %v then %v); state may be left altered, manual cleanup required",
			legName, first, second))
		return
	}
	p.cleanup = append(p.cleanup, legName+": restore verified by two agreeing admin read-backs")
}

// Run executes the probe: admin baseline, low-privilege
// replay, unauthenticated baseline, reflection control,
// second clean low-privilege run. A failed admin
// baseline stops the probe before any low-privilege
// traffic: without a proven privileged function there
// is nothing to attribute.
func Run(ctx context.Context, in Input) (Result, error) {
	if err := in.validate(); err != nil {
		return Result{}, err
	}
	p := &probe{in: in, cleanupOK: true}
	p.res.ProofKind = in.proofKind()
	// Identity auth values join the redact list before
	// any leg runs: auth material under an innocuous
	// header name (X-Custom) would otherwise print raw
	// in leg traces and evidence. Short values are
	// skipped so masking cannot mangle ordinary text.
	for _, id := range []models.Identity{in.Admin, in.Low} {
		values := make([]string, 0, len(id.AuthHeaders)+len(id.Cookies))
		for _, v := range id.AuthHeaders {
			values = append(values, v)
		}
		for _, v := range id.Cookies {
			values = append(values, v)
		}
		for _, v := range values {
			v = strings.TrimSpace(v)
			variants := []string{v}
			if stripped := stripAuthScheme(v); stripped != v {
				variants = append(variants, stripped)
			}
			for _, variant := range variants {
				if len(variant) >= oracle.MinPrivateValueLen &&
					!containsString(p.res.RedactValues, variant) {
					p.res.RedactValues = append(p.res.RedactValues, variant)
				}
			}
		}
		// The credential spellings credentialValues knows
		// (name=value and attribute-stripped forms) join
		// too: a body echoing only the session value
		// inside "session=<value>" is still the secret.
		for variant := range credentialValues(id, true) {
			if len(variant) >= oracle.MinPrivateValueLen &&
				!containsString(p.res.RedactValues, variant) {
				p.res.RedactValues = append(p.res.RedactValues, variant)
			}
		}
	}
	if proof := in.fixedProof(); proof != "" {
		p.res.ProofHash = hashOf(proof)
		p.res.RedactValues = append(p.res.RedactValues, proof)
	}
	// Encoded spellings of every redact value join the
	// list (review 2026-12-28): a trace body carrying
	// the private proof value base64/hex/percent-encoded
	// is the secret in a decodable spelling, and the
	// exact-substring masker printed it raw. Canary
	// markers are already masked in every spelling by
	// MaskCanaries; this binds the private/identity
	// values the same way.
	for _, v := range append([]string{}, p.res.RedactValues...) {
		for _, form := range encodedRedactForms(v) {
			if !containsString(p.res.RedactValues, form) {
				p.res.RedactValues = append(p.res.RedactValues, form)
			}
		}
	}
	p.res.CleanupApplicable = in.stateMode()
	p.res.CleanupVerified = true
	p.res.CleanupDetail = "no state change to clean up"

	adminObs, adminRes, _, err := p.runLeg(ctx, "Admin baseline", in.Admin, false)
	if err != nil {
		return p.finish(), err
	}
	p.res.Admin = adminRes
	baselineOK, baselineReason := judgeBaseline(in, adminObs)
	p.res.BaselineOK = baselineOK
	if !baselineOK {
		p.res.Decision = oracle.Decision{
			Verdict: oracle.Inconclusive, Rule: RuleBaselineFailed,
			Class: oracle.ClassFunctionLevel, OwnerLabel: in.Admin.Label,
			AccessedAs: in.Low.Label, MarkerHash: markerHashOf(in, p.res.ProofHash),
			Reason: baselineReason + "; no low-privilege traffic sent",
		}
		return p.finish(), nil
	}

	lowObs, lowRes, lowMarker, err := p.runLeg(ctx, "Low-privilege (run 1)", in.Low, false)
	if err != nil {
		return p.finish(), err
	}
	p.res.LowFirst = lowRes
	if in.templatedProof() {
		p.res.ProofHash = hashOf(lowMarker)
	}

	unauthObs, unauthRes, _, err := p.runLeg(ctx, "Unauthenticated", models.Identity{Label: UnauthenticatedLabel}, false)
	if err != nil {
		return p.finish(), err
	}
	p.res.Unauth = unauthRes
	// Wave 14C: the public-access control sees encoded
	// spellings too. Proof presence on the low leg stays
	// raw-spelling (no new confirmations), but an
	// unauthenticated body carrying the proof base64/hex/
	// entity-encoded is public access, not a clean control.
	if proof := in.fixedProof(); proof != "" && unauthRes.TransportErr == "" &&
		oracle.ContainsControlValue(unauthRes.Exchange.ResponseBody, proof) {
		unauthObs.ProofPresent = true
	}
	// A public/shared declaration in the unauthenticated
	// control body counts even though that body carries
	// no proof value to anchor a needle check to: the
	// same function URL just declared its object public
	// or shared with the low identity (lane BS wave10).
	unauthDeclPublic, unauthDeclShared := false, false
	if unauthRes.TransportErr == "" {
		unauthDeclPublic, unauthDeclShared = oracle.SharingGrants(
			unauthRes.Exchange.ResponseBody, in.Low.Label)
	}

	reflEcho, reflFailed, reflRes, err := p.reflection(ctx)
	if err != nil {
		return p.finish(), err
	}
	p.res.Reflection = reflRes

	// Second clean run. For non-destructive response
	// probes it runs under fresh (cache-busted)
	// conditions, so a shared cache serving the admin
	// representation cannot manufacture both runs.
	fresh := !in.stateMode() && replay.NonDestructive(in.method())
	low2Obs, low2Res, low2Marker, err := p.runLeg(ctx, "Low-privilege (run 2)", in.Low, fresh)
	if err != nil {
		return p.finish(), err
	}
	p.res.LowSecond = low2Res

	obs := RunObservation{
		AdminLabel: in.Admin.Label, LowLabel: in.Low.Label,
		Method: in.method(), ProofKind: p.res.ProofKind,
		ProofHash: p.res.ProofHash, BaselineOK: true,
		AdminDeclPublic: adminObs.DeclPublic, AdminDeclShared: adminObs.DeclShared,
		UnauthDeclPublic: unauthDeclPublic, UnauthDeclShared: unauthDeclShared,
		Unauth: unauthObs, ReflectionEcho: reflEcho, ReflectionFailed: reflFailed,
	}
	first := obs
	first.Low = lowObs
	second := obs
	second.Low = low2Obs
	// Bound second run (2026-12-24, Week 4 audit): the
	// two low-privilege legs must bind the same method +
	// function URL, not merely reproduce the same proof
	// shape. A templated canary rides in the URL with a
	// fresh marker per leg, so each leg's marker is
	// folded back to the {{marker}} placeholder before
	// binding — the function identity is the template,
	// the marker is proof material, not identity. The
	// fresh leg's cache-buster is tolerated by the
	// binder. Binding failures keep their named rule;
	// only a plain non-reproduction is relabelled.
	//
	// Request-body binding (2026-12-25, wave2 lane G):
	// a POST function carries its target object in the
	// body — POST /admin/delete {"id":1} vs {"id":2} is
	// the same method+URL acting on a different object,
	// and method+URL binding alone would confirm the
	// pair as one finding. Each leg therefore also
	// binds the hash of the body it actually sent
	// (Exchange.RequestBody, not the recorded template),
	// with its fresh marker folded back to {{marker}}
	// exactly as the URL is folded, so a templated
	// canary body still binds while a swapped body
	// object downgrades. The empty body binds too:
	// RequestBodyHash("") is a real digest, supplied on
	// both legs, so no leg can drop its body unnoticed.
	boundURL := func(res replay.Result, marker string) string {
		return foldMarker(res.Exchange.URL, marker)
	}
	outcome := oracle.ConfirmTwiceFunction(
		oracle.FunctionBoundRun{
			Decision: JudgeRun(first), Method: in.method(),
			FunctionURL:     boundURL(lowRes, lowMarker),
			ProofValueHash:  p.res.ProofHash,
			RequestBodyHash: boundBodyHash(lowRes.Exchange.RequestBody, lowMarker),
		},
		oracle.FunctionBoundRun{
			Decision: JudgeRun(second), Method: in.method(),
			FunctionURL:     boundURL(low2Res, low2Marker),
			ProofValueHash:  p.res.ProofHash,
			RequestBodyHash: boundBodyHash(low2Res.Exchange.RequestBody, low2Marker),
		},
	)
	decision := outcome.Decision
	// Response-object binding (lane BS wave10): the
	// binder binds the request both runs sent, but a
	// response proof served on a different object each
	// run (id 1, then id 2) is not one reproduced
	// finding — the same conservative rule the binder
	// applies to a different request object. Only a
	// named id on both low responses can disagree; a
	// list/unnamed body binds nothing either way.
	if decision.Verdict == oracle.Confirmed && !in.stateMode() {
		id1 := oracle.SnapshotFrom(lowRes, in.fixedProof()).ObjectID
		id2 := oracle.SnapshotFrom(low2Res, in.fixedProof()).ObjectID
		if id1 != "" && id2 != "" && id1 != id2 {
			decision.Verdict = oracle.Inconclusive
			decision.Rule = oracle.RuleFunctionBindingMismatch
			decision.Reportable = false
			decision.Reproductions = 1
			decision.Reason = "confirmed twice but the proof was served on a different response object each run; not one reproduced finding, not reportable"
		}
	}
	if decision.Verdict == oracle.Inconclusive && decision.Reproductions == 1 &&
		decision.Rule != oracle.RuleFunctionBindingMismatch &&
		decision.Rule != oracle.RuleFunctionBindingUnbound &&
		decision.Rule != oracle.RuleRequestBindingMismatch &&
		decision.Rule != oracle.RuleRequestBindingUnbound &&
		decision.Rule != oracle.RuleProofValueMismatch &&
		decision.Rule != oracle.RuleProofValueUnbound {
		decision.Rule = RuleNotReproduced
	}
	p.res.Decision = decision
	return p.finish(), nil
}

func (p *probe) finish() Result {
	// Reasons and cleanup notes can echo transport or
	// restore errors that carry the proof value or an
	// identity credential; mask before anything prints.
	p.res.Decision.Reason = p.redact(p.res.Decision.Reason)
	if p.in.stateMode() {
		p.res.CleanupVerified = p.cleanupOK
		if len(p.cleanup) > 0 {
			p.res.CleanupDetail = strings.Join(p.cleanup, "; ")
		} else {
			p.res.CleanupDetail = "no privileged effect was achieved; nothing to clean up"
		}
		p.res.CleanupDetail = p.redact(p.res.CleanupDetail)
	}
	return p.res
}

func markerHashOf(in Input, proofHash string) string {
	if in.Marker != "" || in.templatedProof() {
		return proofHash
	}
	return ""
}

// judgeBaseline decides whether the admin leg proved
// the privileged function: it must succeed, and in
// proof modes it must exhibit the proof/effect.
func judgeBaseline(in Input, obs legObs) (bool, string) {
	if obs.PreStateWrong {
		return false, "admin baseline pre-state already shows the effect (or lacks the value to remove); state cannot be attributed"
	}
	if obs.VerifyUnreadable {
		return false, "admin verify read-back was unreadable; baseline effect cannot be judged"
	}
	if obs.TransportErr != "" {
		return false, "admin baseline received no response: " + obs.TransportErr
	}
	if obs.Status < 200 || obs.Status >= 300 {
		return false, fmt.Sprintf("admin baseline did not succeed (status %d); the supplied admin identity or recorded request does not prove a privileged function", obs.Status)
	}
	if in.stateMode() {
		if !obs.EffectPresent {
			return false, "admin baseline succeeded but the admin verify read-back shows no privileged effect; effect expectation does not match this function"
		}
		return true, ""
	}
	if in.fixedProof() != "" && !obs.ProofPresent {
		return false, "admin baseline succeeded but its response does not contain the proof value; expectation does not match this function"
	}
	return true, ""
}

// reflection sends the proof value in a junk parameter
// to a control path as the low-privilege identity. If
// it echoes, a response-body match may be reflection.
func (p *probe) reflection(ctx context.Context) (echo, failed bool, res replay.Result, err error) {
	value := p.in.fixedProof()
	if value == "" {
		m, merr := canary.Mint()
		if merr != nil {
			return false, false, replay.Result{}, fmt.Errorf("mint canary: %w", merr)
		}
		value = m
		p.res.RedactValues = append(p.res.RedactValues, value)
	}
	u, perr := url.Parse(p.in.Request.URL)
	if perr != nil {
		return false, true, replay.Result{}, nil
	}
	control := u.Scheme + "://" + u.Host + "/b0la-negative-control?test=" + url.QueryEscape(value)
	req := models.Exchange{IdentityLabel: recordedLabel, Method: "GET", URL: control}
	res, err = p.in.Engine.Replay(ctx, req, p.in.Low)
	if err != nil {
		return false, false, replay.Result{}, err
	}
	// Encoded echo is still echo (wave 14C): a control
	// endpoint that base64/entity-encodes the junk value
	// reflects input just as a raw echo does.
	echo = oracle.ContainsControlValue(res.Exchange.ResponseBody, value)
	// A refused control (401/403) never tested echo:
	// it is not a clean control. A 404 with no echo is
	// clean — the server processed the junk parameter
	// and reflected nothing. Throttling, timing,
	// proxy-auth and login-redirect answers likewise
	// never tested echo (lane E).
	failed = res.TransportErr != "" || res.Exchange.Status >= 500 ||
		res.Exchange.Status == 401 || res.Exchange.Status == 403 ||
		res.Exchange.Status == 0 ||
		(res.Exchange.Status >= 300 && res.Exchange.Status < 400) ||
		systematicControlStatus(res.Exchange.Status)
	mark := "no"
	if echo {
		mark = "yes"
	}
	p.addLeg("Reflection control", p.in.Low.Label, res, mark)
	return echo, failed, res, nil
}

// validProofHash reports whether s is a non-empty hex
// string, the shape hashOf produces. Length is not
// pinned: short hex hashes in older records still bind
// consistently across the two runs ConfirmTwice compares.
func validProofHash(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f' ||
			'A' <= r && r <= 'F') {
			return false
		}
	}
	return true
}

// JudgeRun classifies one low-privilege run against
// the admin baseline and controls. Deterministic only:
// CONFIRMED requires the proof value or the
// admin-verified effect under the low-privilege
// identity, with public-access and reflection controls
// clean. A single CONFIRMED is a candidate; Run
// requires the second clean run via oracle.ConfirmTwice.
func JudgeRun(obs RunObservation) oracle.Decision {
	d := oracle.Decision{
		Class:      oracle.ClassFunctionLevel,
		OwnerLabel: strings.TrimSpace(obs.AdminLabel),
		AccessedAs: strings.TrimSpace(obs.LowLabel),
	}
	// A self-access confirms nothing, however the proof
	// flags read (mirrors oracle.Judge; ConfirmTwice also
	// downgrades it, but a single-run CONFIRMED candidate
	// naming one identity on both sides is already false).
	if d.OwnerLabel == "" || d.AccessedAs == "" ||
		proofcontract.FoldIdentityLabel(d.OwnerLabel) ==
			proofcontract.FoldIdentityLabel(d.AccessedAs) {
		d.Verdict, d.Rule = oracle.Inconclusive, oracle.RuleSameIdentity
		d.Reason = "admin and low-privilege labels must be distinct named identities; a self-replay proves nothing"
		return d
	}
	// A proof-kind run must bind the admin proof value by
	// hash: an empty or non-hex hash names nothing the low
	// identity can be said to have received, and must not
	// ride raw into the reason string.
	switch obs.ProofKind {
	case ProofCanary, ProofPrivate, ProofState:
		if !validProofHash(obs.ProofHash) {
			d.Verdict, d.Rule = oracle.Inconclusive, RuleControlFailed
			d.Reason = "proof value is not bound by a valid proof hash; privileged proof cannot be attributed"
			return d
		}
	}
	if obs.ProofKind == ProofCanary || obs.ProofKind == ProofState {
		d.MarkerHash = obs.ProofHash
	}
	if obs.ProofKind == ProofPrivate {
		d.Field = "expected_value"
	}
	if !obs.BaselineOK {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleBaselineFailed
		d.Reason = obs.BaselineReason
		return d
	}
	low := obs.Low
	if low.TransportErr != "" {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleTransportError
		d.Reason = "low-privilege replay received no response: " + low.TransportErr
		return d
	}
	if low.Status == 0 && !low.PreStateWrong && !low.VerifyUnreadable {
		// No response was recorded for the low leg; a
		// proof/effect flag alone confirms nothing.
		d.Verdict, d.Rule = oracle.Inconclusive, RuleTransportError
		d.Reason = "low-privilege replay recorded no response; cannot judge function-level authorization"
		return d
	}
	// An inconsistent low-leg record confirms nothing
	// (review 2026-12-28, mirroring oracle.Judge): a
	// skipped leg never presented the low identity, a
	// status outside the HTTP range is not a response
	// record, and a proof value recorded beside a
	// no-body status (1xx interim, 204/205, 304) is a
	// merged/fabricated record, however strong the
	// proof flag looks. A state effect read back after
	// a 204 delete stays genuine: the effect is judged
	// from the admin read-back, not the action body.
	if low.Skipped && !low.PreStateWrong && !low.VerifyUnreadable {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleControlFailed
		d.Reason = "low-privilege leg was skipped; no low-privilege presentation was judged"
		return d
	}
	if !(low.Status == 0 && (low.PreStateWrong || low.VerifyUnreadable)) &&
		(low.Status < 100 || low.Status > 599) {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleTransportError
		d.Reason = fmt.Sprintf("no valid HTTP response recorded for the low-privilege leg (status %d); cannot judge function-level authorization", low.Status)
		return d
	}
	if (obs.ProofKind == ProofCanary || obs.ProofKind == ProofPrivate) &&
		low.ProofPresent &&
		(low.Status < 200 || low.Status == 204 ||
			low.Status == 205 || low.Status == 304) {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleTransportError
		d.Reason = fmt.Sprintf("status %d carries no response body, but a proof value was recorded for the low-privilege leg; inconsistent evidence record, cannot judge", low.Status)
		return d
	}

	if obs.ProofKind == ProofState {
		return judgeStateRun(obs, d)
	}

	if obs.ProofKind == ProofCanary || obs.ProofKind == ProofPrivate {
		if low.ProofPresent {
			if obs.Unauth.ProofPresent {
				d.Verdict, d.Rule = oracle.Inconclusive, RulePublicAccess
				d.Reason = "proof value visible without any credentials: public access / broken authentication, not function-level authorization bypass"
				return d
			}
			if obs.Unauth.TransportErr != "" || obs.Unauth.Status >= 500 ||
				obs.Unauth.Status == 0 || obs.Unauth.Skipped || obs.Unauth.VerifyUnreadable ||
				systematicControlStatus(obs.Unauth.Status) {
				// Status 0 / skipped: the control never
				// ran, which is not a clean control. A
				// throttled/redirected control never judged
				// public access either (lane E).
				d.Verdict, d.Rule = oracle.Inconclusive, RuleControlFailed
				d.Reason = "unauthenticated control could not be judged; public access cannot be ruled out"
				return d
			}
			if obs.ReflectionEcho {
				d.Verdict, d.Rule = oracle.Inconclusive, RuleReflected
				d.Reason = "proof value echoed by the reflection control; a response match may be reflected input, not privileged data"
				return d
			}
			if obs.ReflectionFailed {
				d.Verdict, d.Rule = oracle.Inconclusive, RuleControlFailed
				d.Reason = "reflection control could not be judged; reflected input cannot be ruled out"
				return d
			}
			// Shared-by-design (lane AL): the proof
			// object declares itself public or shared
			// with the low-privilege identity — in the
			// admin baseline, the low response, or
			// both. Receiving it is legitimate access,
			// not a function-level bypass, mirroring
			// oracle.Judge on the read paths. State
			// proof is unaffected: sharing an object
			// does not grant the privileged function.
			if obs.AdminDeclPublic || low.DeclPublic || obs.UnauthDeclPublic {
				d.Verdict, d.Rule = oracle.Inconclusive, RulePublicAccess
				d.Reason = "proof object declares itself public in the response (or the response is parser-ambiguous JSON: duplicate keys/trailing data); public access, not function-level authorization bypass"
				return d
			}
			if obs.AdminDeclShared || low.DeclShared || obs.UnauthDeclShared {
				d.Verdict, d.Rule = oracle.Inconclusive, oracle.RuleSharedBaseline
				d.Reason = fmt.Sprintf("proof object declares itself shared with %s in the response; a sharee receiving it is legitimate access, not function-level authorization bypass", d.AccessedAs)
				return d
			}
			d.Verdict, d.Rule = oracle.Confirmed, RulePrivilegedProof
			d.Reason = fmt.Sprintf("%s (low-privilege) received the privileged proof value (sha256 %s) that only the %s baseline serves; unauthenticated and reflection controls are clean (low-privilege status %d)",
				d.AccessedAs, obs.ProofHash, d.OwnerLabel, low.Status)
			return d
		}
		switch {
		case low.Status == 401 || low.Status == 202 || low.Status == 206:
			// Session shell / async acceptance / partial
			// content: the endpoint never judged the low
			// identity's function rights (or has not served
			// the full response yet), so no proof value is
			// not proof of enforcement, and the shell
			// repeats identically on run 2 (2026-12-26;
			// mirrors stateverify/oracle's systematic set).
			d.Verdict, d.Rule = oracle.Inconclusive, RuleStateAmbiguous
			d.Reason = fmt.Sprintf("low-privilege response answered %d with no proof value (session expiry, async acceptance or partial content cannot be excluded); re-authenticate/settle and re-run", low.Status)
		case isRefusal(low.Status, true):
			d.Verdict, d.Rule = oracle.NotConfirmed, RuleRefused
			d.Reason = fmt.Sprintf("privileged function refused the low-privilege identity with status %d and served no proof value", low.Status)
		case low.Status >= 500:
			d.Verdict, d.Rule = oracle.Inconclusive, RuleServerError
			d.Reason = fmt.Sprintf("server error status %d; cannot judge function-level authorization", low.Status)
		case low.Status >= 300 && low.Status < 400:
			d.Verdict, d.Rule = oracle.Inconclusive, RuleRedirect
			d.Reason = fmt.Sprintf("redirect status %d not followed; cannot judge", low.Status)
		case low.Status >= 200 && low.Status < 300:
			d.Verdict, d.Rule = oracle.NotConfirmed, RuleNoProof
			d.Reason = "low-privilege response served no privileged proof value; privileged data was withheld"
		default:
			d.Verdict, d.Rule = oracle.Inconclusive, RuleServedUnproven
			d.Reason = fmt.Sprintf("unexpected status %d with no proof value", low.Status)
		}
		return d
	}

	// No proof supplied: similarity never confirms.
	switch {
	case low.Status == 401:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleStateAmbiguous
		d.Reason = "low-privilege replay answered 401 (session expiry cannot be excluded); the endpoint never judged function-level authorization — re-authenticate and re-run"
	case low.Status == 403 || low.Status == 404:
		d.Verdict, d.Rule = oracle.NotConfirmed, RuleRefused
		d.Reason = fmt.Sprintf("privileged function refused the low-privilege identity with status %d", low.Status)
	case low.Status >= 500:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleServerError
		d.Reason = fmt.Sprintf("server error status %d; cannot judge function-level authorization", low.Status)
	case low.Status >= 300 && low.Status < 400:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleRedirect
		d.Reason = fmt.Sprintf("redirect status %d not followed; cannot judge", low.Status)
	case low.Status >= 200 && low.Status < 300:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleServedUnproven
		d.Reason = "low-privilege identity was served a success response, but no canary marker, private value or state effect was supplied to prove privileged access; status/size/timing similarity never confirms"
	default:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleServedUnproven
		d.Reason = fmt.Sprintf("status %d without proof cannot decide function-level authorization (validation failures can mean the function was reached)", low.Status)
	}
	return d
}

func judgeStateRun(obs RunObservation, d oracle.Decision) oracle.Decision {
	low, unauth := obs.Low, obs.Unauth
	if low.PreStateWrong {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleAlreadyEffected
		d.Reason = "state already showed the effect before the low-privilege action (restore/reset did not hold); effect cannot be attributed, action not sent"
		return d
	}
	if low.VerifyUnreadable {
		d.Verdict, d.Rule = oracle.Inconclusive, RuleStateAmbiguous
		d.Reason = "admin verify read-back around the low-privilege action was unreadable; effect cannot be judged"
		return d
	}
	if low.EffectPresent {
		if unauth.EffectPresent {
			d.Verdict, d.Rule = oracle.Inconclusive, RulePublicAccess
			d.Reason = "unauthenticated action also achieved the privileged effect: public access / broken authentication, not function-level authorization bypass"
			return d
		}
		if unauth.Skipped || unauth.VerifyUnreadable || unauth.TransportErr != "" ||
			unauth.Status == 0 || unauth.Status >= 500 ||
			systematicControlStatus(unauth.Status) {
			// A crashed unauthenticated leg (5xx, no
			// effect) is not a clean control, mirroring
			// the response-proof rule; neither is a
			// throttled/redirected one (lane E).
			d.Verdict, d.Rule = oracle.Inconclusive, RuleControlFailed
			d.Reason = "unauthenticated control could not be judged; public access cannot be ruled out"
			return d
		}
		d.Verdict, d.Rule = oracle.Confirmed, RuleStateEffect
		d.Reason = fmt.Sprintf("%s (low-privilege) achieved the privileged effect: admin verify read-back shows it after the %s action (status %d) and did not before; unauthenticated control achieved no effect",
			d.AccessedAs, obs.Method, low.Status)
		return d
	}
	switch {
	case low.Status >= 500:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleServerError
		d.Reason = fmt.Sprintf("server error status %d and no verified effect; cannot judge function-level authorization", low.Status)
	case low.Status >= 300 && low.Status < 400:
		d.Verdict, d.Rule = oracle.Inconclusive, RuleRedirect
		d.Reason = fmt.Sprintf("redirect status %d not followed and no verified effect; cannot judge", low.Status)
	case low.Status == 202:
		// Accepted asynchronously: the effect may land
		// after the verify reads. No verified effect yet
		// is not proof of enforcement (lane E; mirrors
		// oracle.JudgeWrite's 202 rule).
		d.Verdict, d.Rule = oracle.Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("low-privilege %s was accepted asynchronously (202) and the admin verify read-back shows no effect yet; settle/poll before judging", obs.Method)
	case low.Status == 401 || systematicControlStatus(low.Status):
		// Session expiry / throttling/timing/proxy-auth:
		// the endpoint never
		// judged authorization, so an unchanged state is
		// not proof of enforcement and repeats identically
		// on the second clean run (lane E).
		d.Verdict, d.Rule = oracle.Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("admin verify read-back shows no effect, but the low-privilege %s was answered %d (throttling, timing or proxy-auth cannot be excluded); the endpoint never judged authorization — retry and re-run", obs.Method, low.Status)
	default:
		d.Verdict, d.Rule = oracle.NotConfirmed, RuleNoProof
		d.Reason = fmt.Sprintf("admin verify read-back shows no privileged effect after the low-privilege %s (status %d); function was refused or no-op", obs.Method, low.Status)
	}
	return d
}

// systematicControlStatus reports statuses that never
// judge authorization: async acceptance (202, effect/proof
// may land after the read), proxy-auth (407), timing and
// throttling (408/421/425/429), partial content (206)
// and sub-200 non-acceptance. A control leg answered
// this way is not a clean control, and a low-privilege
// action answered this way with no verified effect is
// not proof of enforcement (lane E, 2026-12-25;
// mirrors the oracle's systematic-refusal set).
// Genuine enforcement answers stay clean, including an
// unauthenticated login redirect (3xx): a public
// function would serve the unauthenticated leg, not
// bounce it to login (wave52 boundary).
func systematicControlStatus(status int) bool {
	switch status {
	case 202, 206, 407, 408, 411, 413, 414, 415, 416, 417,
		421, 425, 429, 431:
		// Request-shape statuses (411/413/414/415/416/
		// 417/431) never judge authorization either
		// (lane M, mirroring oracle systematic set).
		return true
	}
	return status != 0 && status < 200
}

// isRefusal mirrors the oracle's refusal set against a
// known-good baseline: 401/403/404 always, plus the
// non-standard enforcement 4xx when the admin baseline
// succeeded with the identical request.
func isRefusal(status int, baselineOK bool) bool {
	switch status {
	case 401, 403, 404:
		return true
	case 400, 405, 406, 409, 410, 422:
		return baselineOK
	}
	return false
}

// jsonBodyKeyRe finds every JSON object key in a
// recorded body, duplicates included: servers disagree
// on first-vs-last duplicate wins, so a secret hiding
// behind an empty first "token" still rides the replay
// (review 2026-12-28).
var jsonBodyKeyRe = regexp.MustCompile(`"([^"\\]{1,128})"\s*:`)

// bodyCarriesCredential mirrors stateverify's recorded-
// body credential bar. Every key occurrence is judged
// (JSON keys and form fields, unicode escapes decoded
// first), not just the first spelling of a short list:
// refresh_token, client_secret, form token= and
// {"\u0074oken":...} all carried a recorded credential
// past the old substring scan.
//
// Review 2026-12-28 second pass: double-encoded
// carriers (%2574oken=…, a double-escaped JSON key, an
// escape-of-percent form assignment) decoded only
// halfway and slipped past, so the scan also runs over
// bounded decoded variants (unicode escapes and
// percent, composed).
func bodyCarriesCredential(body string) bool {
	seen := map[string]bool{body: true}
	frontier := []string{body}
	for round := 0; round < 4 && len(seen) < 16; round++ {
		var next []string
		for _, v := range frontier {
			if bodyCarriesCredentialPlain(v) {
				return true
			}
			for _, dec := range []string{
				decodeUnicodeEscapes(v), pctDecodeScan(v),
			} {
				if dec != v && !seen[dec] && len(seen) < 16 {
					seen[dec] = true
					next = append(next, dec)
				}
			}
		}
		frontier = next
	}
	for _, v := range frontier {
		if bodyCarriesCredentialPlain(v) {
			return true
		}
	}
	return false
}

func bodyCarriesCredentialPlain(body string) bool {
	decoded := decodeUnicodeEscapes(body)
	for _, m := range jsonBodyKeyRe.FindAllStringSubmatchIndex(decoded, -1) {
		if !bodyCredentialKey(decoded[m[2]:m[3]]) {
			continue
		}
		if credentialValuePresent(decoded[m[1]:]) {
			return true
		}
	}
	for _, pair := range strings.FieldsFunc(decoded, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		name = queryUnescapeRepeated(name)
		if !bodyCredentialKey(strings.TrimSpace(name)) {
			continue
		}
		value = queryUnescapeRepeated(value)
		if credentialValuePresent(value) {
			return true
		}
	}
	return false
}

// credentialValuePresent reports whether the text after
// a credential key carries an actual value. Empty,
// null, a {{marker}} canary plant and redacted
// placeholders are not credentials.
func credentialValuePresent(rest string) bool {
	rest = strings.TrimLeft(rest, " \t\r\n:\"'")
	if rest == "" || strings.HasPrefix(rest, "}") ||
		strings.HasPrefix(rest, "]") || strings.HasPrefix(rest, ",") ||
		strings.HasPrefix(rest, "&") || strings.HasPrefix(rest, "{{marker}}") {
		return false
	}
	lower := strings.ToLower(rest)
	for _, placeholder := range []string{
		"null", "redacted", "<redacted>", "[redacted]", "***",
	} {
		if strings.HasPrefix(lower, placeholder) {
			return false
		}
	}
	return true
}

// bodyCredentialKey judges a recorded-body field name.
// It is narrower than authShaped: a role/identity/private
// payload field is the function being invoked, not auth
// material, and a bare "key" is an ordinary KV field —
// but a qualified key (access_key, AccessKey,
// signingKey) and every token/password/secret/session
// spelling names the credential it carries. Metadata
// compounds (token_type, grant_type) stay ordinary.
func bodyCredentialKey(name string) bool {
	folded := foldAuthName(name)
	n := strings.ToLower(folded)
	normalised := strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(n)
	switch normalised {
	case "token_type", "password_hint", "auth_type",
		"credential_type", "session_type", "grant_type":
		return false
	}
	if parts := strings.FieldsFunc(folded, func(r rune) bool {
		return r == '[' || r == ']'
	}); len(parts) > 1 || (len(parts) == 1 && parts[0] != folded) {
		for _, part := range parts {
			if bodyCredentialKey(part) {
				return true
			}
		}
		return false
	}
	words := []string{}
	for _, seg := range strings.FieldsFunc(folded, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	}) {
		for _, word := range camelWords(seg) {
			words = append(words, strings.ToLower(word))
		}
		// Glued lowercase compounds: accesstoken,
		// sessionid, xapikey.
		lower := strings.ToLower(seg)
		if strings.HasSuffix(lower, "token") ||
			strings.HasPrefix(lower, "session") ||
			strings.Contains(lower, "apikey") {
			return true
		}
	}
	for i, word := range words {
		switch word {
		case "token", "password", "passwd", "pwd", "passcode", "pass",
			"secret", "session", "auth", "authorization",
			"cookie", "credential", "credentials", "jwt",
			"bearer", "signature", "apikey", "csrf", "xsrf",
			"otp", "passphrase", "sid", "sess", "sig":
			return true
		case "key":
			if i > 0 {
				switch words[i-1] {
				case "api", "access", "secret", "private",
					"signing", "master", "encryption",
					"session", "auth", "client":
					return true
				}
			}
		}
	}
	return false
}
