// Package oracle is the deterministic judge: the only
// code allowed to declare that one identity received
// another's private data. No LLM, no similarity score.
//
// Verdict rules, in proof-strength order:
//  1. CONFIRMED — the replayed response (identity B)
//     contains a canary marker registered to identity A,
//     or an owner-only private value (distinctive value
//     seen in A's traffic, never in B's own baseline).
//  2. NOT_CONFIRMED — access was refused (403/404,
//     or another refusal 4xx against a known-good
//     owner baseline)
//     or B received only its own/public content: no
//     A-marker, no A-private value.
//  3. INCONCLUSIVE — transport error, 5xx, redirect,
//     empty/similar-but-unproven 2xx (Autorize's
//     "Bypassed!" shape), or the marker/value also
//     appears in B's baseline (shared object): the
//     observation cannot decide.
//
// Status+body similarity alone NEVER confirms. A single
// CONFIRMED is a candidate; it becomes reportable only
// after a second clean run independently confirms
// (ConfirmTwice), matching the proofcontract bar.
package oracle

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Verdict is the oracle's classification of one replay.
type Verdict string

const (
	Confirmed    Verdict = "CONFIRMED"
	NotConfirmed Verdict = "NOT_CONFIRMED"
	Inconclusive Verdict = "INCONCLUSIVE"
)

// Class separates finding classes that must never be
// conflated in a report (Kimi review 2026-12-14):
// reading the object, reading it with private fields
// stripped, writing it, deleting it, transitioning its
// state, or receiving it from a shared cache.
type Class string

const (
	ClassObjectRead      Class = "object_read"
	ClassFieldStripped   Class = "field_stripped_read"
	ClassObjectWrite     Class = "object_write"
	ClassObjectDelete    Class = "object_delete"
	ClassStateTransition Class = "state_transition"
	ClassCacheLeak       Class = "cache_leak"
	// ClassFunctionLevel is a vertical (BFLA) finding:
	// a low-privilege identity achieved a privileged
	// function, proven by internal/bfla. It is never
	// merged with object-level classes: the fix is a
	// role/function check, not an ownership scope.
	ClassFunctionLevel Class = "function_level"
	ClassNone          Class = ""
)

// Rule names the deterministic rule that decided.
const (
	RuleCanaryMarker   = "canary_marker_match"
	RulePrivateValue   = "owner_private_value_match"
	RuleRefused        = "access_refused"
	RuleNoPrivateData  = "no_private_data"
	RuleTransportError = "transport_error"
	RuleServerError    = "server_error"
	RuleRedirect       = "redirect"
	RuleSharedBaseline = "shared_baseline"
	RuleReflectedInput = "reflected_input"
	RulePublicAccess   = "public_access"
	RuleUnproven2xx    = "unproven_2xx"
	RuleEmptyResponse  = "empty_response"
	RuleObjectNoMarker = "object_without_marker"
	RuleCacheLeak      = "cache_leak"
	RuleSameIdentity   = "same_identity"
	// RuleControlFailed: a reflection/public control leg
	// could not be judged (transport error, 5xx, refused
	// control, no probe), so a would-be confirmation is
	// INCONCLUSIVE — an unrun control is not a clean one
	// (wave 14C; verify-action/bfla already fail closed).
	RuleControlFailed = "control_failed"
	// RuleSystematicRefusal: the response is a
	// systematic refusal (soft-200 session/token
	// expiry, throttling, login bounce/challenge, or a
	// 407/408/421/425/429 status) that never judged
	// authorization. It repeats identically on the
	// second clean run, so it is INCONCLUSIVE, never
	// proof of enforcement (lane A; JudgeWrite already
	// downgraded the write-leg form).
	RuleSystematicRefusal = "systematic_refusal"
)

// PrivateValue is one owner-only distinctive value: a
// field value observed in the owner's traffic that must
// never appear in another identity's response. Values
// shorter than MinPrivateValueLen are ignored — short
// values collide with ordinary content.
type PrivateValue struct {
	Field string
	Value string
}

// MinPrivateValueLen is the minimum length for a private
// value to count as distinctive evidence.
const MinPrivateValueLen = 8

// Input is everything the oracle may look at. Baseline
// is B's own recorded traffic (what B legitimately sees);
// anything already there proves nothing when replayed.
type Input struct {
	OwnerLabel     string
	AccessedAs     string
	Replay         replay.Result
	Registry       *canary.Registry
	PrivateValues  []PrivateValue
	BaselineBodies []string
	// NegativeControlBody is the response to sending the
	// marker in a junk parameter to the same endpoint
	// (Gemini review 2026-12-14). If the marker echoes
	// there, the server reflects input and a marker match
	// proves nothing.
	NegativeControlBody string
	// UnauthenticatedBody is the response to the same
	// request with no credentials. Marker visible there
	// is public access / broken auth, not BOLA.
	UnauthenticatedBody string
	// NegativeControlFailed / UnauthenticatedFailed mark
	// a control leg that could not be judged: it errored,
	// got no response or a 5xx, was refused before it
	// could echo (reflection leg), or no probe value was
	// available. Either one blocks confirmation: the
	// empty body of a failed leg is not evidence the
	// control was clean (wave 14C fail-closed controls).
	NegativeControlFailed bool
	UnauthenticatedFailed bool
	// OwnerStatus is the HTTP status of the owner's own
	// identical request (0 = unknown). It separates a
	// refusal from a malformed request: Juice Shop
	// answers a cross-identity address read with 400
	// "Malicious activity detected" (found live
	// 2026-12-16), which is enforcement, not ambiguity —
	// but only when the owner's identical request
	// succeeded. Without a known-good owner baseline a
	// non-standard 4xx stays INCONCLUSIVE.
	OwnerStatus int
	// ObjectID identifies the owner's object. A 2xx
	// response naming the object but carrying neither
	// marker nor private value is a field-stripped read:
	// object-level access with field-level enforcement —
	// a distinct class, never silently merged with a
	// full read or a refusal.
	ObjectID string
}

// Decision is one oracle verdict with its rule and a
// human-readable reason. MarkerHash is set when a canary
// decided; the raw marker never appears here.
type Decision struct {
	Verdict       Verdict
	Rule          string
	Reason        string
	OwnerLabel    string
	AccessedAs    string
	MarkerHash    string
	Field         string // private-value field, when that rule decided
	FieldPath     string // JSON path where the canary marker matched, when locatable
	Class         Class
	Reportable    bool // true only after second clean run (ConfirmTwice)
	Reproductions int
}

// distinctIdentities reports whether owner and accessed-as
// name two different identities. Labels differing only by
// case or surrounding whitespace are the same identity:
// a self-replay must never confirm, however it is spelled
// (JudgeWrite already enforced this; Judge did not).
func distinctIdentities(owner, accessed string) bool {
	owner, accessed = foldIdentityLabel(owner),
		foldIdentityLabel(accessed)
	return owner != "" && accessed != "" && owner != accessed
}

// labelHasControls reports whether a label carries C0/C1
// or DEL control characters. The registry refuses to
// mint for such an owner label, so a Judge input naming
// one can never match its marker and would otherwise
// fall through to NOT_CONFIRMED — a false "enforced"
// verdict from a malformed label, with the raw control
// bytes riding into Decision reasons and finding titles
// (wave3 lane A). Format/variation characters are not
// controls here: the identity fold already drops them.
func labelHasControls(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return true
		}
	}
	return false
}

// sanitizeFieldText neutralises control/format runes in
// a recorded field name before it is stored on a
// Decision: the proof (a private value in the body)
// stands, but an ESC/newline in a JSON key must not
// ride into evidence packs and terminal reports.
func sanitizeFieldText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) {
			return '?'
		}
		return r
	}, s)
}

// foldIdentityLabel is proofcontract.FoldIdentityLabel
// plus the invisible filler runes it does not drop
// (braille blank, Hangul fillers, Khmer inherent and
// Mongolian variation selectors — review 2026-12-30):
// a self-replay or sharee spelled "alice<U+2800>" is
// still alice, however blank it renders.
func foldIdentityLabel(s string) string {
	return stripInvisibleFillers(proofcontract.FoldIdentityLabel(s))
}

func isInvisibleFiller(r rune) bool {
	switch r {
	case '\u2800', '\u115f', '\u1160', '\u3164', '\uffa0',
		'\u17b4', '\u17b5', '\u180b', '\u180c', '\u180d',
		'\u180f', '\ufffe', '\uffff':
		return true
	}
	return false
}

func stripInvisibleFillers(s string) string {
	if !strings.ContainsAny(s,
		"\u2800\u115f\u1160\u3164\uffa0\u17b4\u17b5\u180b\u180c\u180d\u180f\ufffe\uffff") {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isInvisibleFiller(r) {
			return -1
		}
		return r
	}, s)
}

// sameIdentity reports whether two labels name the same
// identity under the fold every later surface applies
// (proofcontract.FoldIdentityLabel: format/variation
// characters dropped, fullwidth and lookalike spellings
// folded). Plain EqualFold let a self-replay spelled
// "alice<ZWSP>" confirm and skipped the registered
// marker when the owner label carried a format character
// (review 2026-12-29).
func sameIdentity(a, b string) bool {
	fa, fb := foldIdentityLabel(a), foldIdentityLabel(b)
	return fa != "" && fa == fb
}

// decodeUTF16View returns the text a UTF-16 reader
// sees when body is a UTF-16LE/BE rendering (lane H
// 2027-01-01), or body unchanged. Detection is strict:
// a BOM, or at least 90% of sampled byte pairs in one
// consistent parity with a zero high byte beside a
// printable low byte. Judging the decoded view keeps
// proof, sharing declarations and state hashes in the
// charset the server actually served: a UTF-16 public
// object confirmed as BOLA, and a charset switch
// between pre/post reads confirmed as alteration.
func decodeUTF16View(body string) string {
	raw := []byte(body)
	bigEndian := false
	// A BOM alone is not proof: binary garbage can
	// start ff fe (fuzz wave8C prefix). The bytes after
	// it must still show the parity pattern below.
	bom := 0
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		bom = 2
	} else if len(raw) >= 2 && raw[0] == 0xfe && raw[1] == 0xff {
		bom = 2
		bigEndian = true
	}
	{
		rest := raw[bom:]
		if len(rest) < 8 || !strings.Contains(string(rest), "\x00") {
			return body
		}
		sample := rest
		if len(sample) > 512 {
			sample = sample[:512]
		}
		pairs := len(sample) / 2
		le, be := 0, 0
		for i := 0; i < pairs; i++ {
			lo, hi := sample[2*i], sample[2*i+1]
			if hi == 0 && lo >= 0x09 && lo != 0x7f {
				le++
			}
			if lo == 0 && hi >= 0x09 && hi != 0x7f {
				be++
			}
		}
		switch {
		case le*10 >= pairs*9 && le > be:
			bigEndian = false
		case be*10 >= pairs*9 && be > le:
			bigEndian = true
		default:
			return body
		}
		raw = rest
	}
	if len(raw)%2 == 1 {
		raw = raw[:len(raw)-1]
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		if bigEndian {
			units[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
		} else {
			units[i] = uint16(raw[2*i+1])<<8 | uint16(raw[2*i])
		}
	}
	return string(utf16.Decode(units))
}

// Judge classifies one replay deterministically.
func Judge(in Input) Decision {
	ownerLabel := strings.TrimSpace(in.OwnerLabel)
	accessedAs := strings.TrimSpace(in.AccessedAs)
	d := Decision{OwnerLabel: ownerLabel, AccessedAs: accessedAs}
	res := in.Replay
	body := res.Exchange.ResponseBody
	status := res.Exchange.Status

	if !distinctIdentities(ownerLabel, accessedAs) {
		d.Verdict, d.Rule = Inconclusive, RuleSameIdentity
		d.Reason = "owner and accessed-as must be distinct named identities; a self-replay proves nothing"
		return d
	}
	if labelHasControls(ownerLabel) || labelHasControls(accessedAs) {
		d.OwnerLabel = sanitizeFieldText(ownerLabel)
		d.AccessedAs = sanitizeFieldText(accessedAs)
		d.Verdict, d.Rule = Inconclusive, RuleSameIdentity
		d.Reason = "identity labels carry control characters; the record cannot be judged or safely reported"
		return d
	}
	if res.TransportErr != "" {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		// The raw transport error carries the request URL
		// (query token and all) in Go's http errors; the
		// reason travels into evidence packs, so it is
		// never echoed (review 2026-12-30).
		d.Reason = "no response received (transport error; details withheld)"
		return d
	}
	// A status outside the HTTP range is not a response
	// record at all (0 = nothing recorded): a marker in
	// such a record is fabricated/partial evidence, not a
	// leak. Real error statuses (403/5xx) still judge.
	if status < 100 || status > 599 {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = fmt.Sprintf("no valid HTTP response recorded (status %d); cannot judge", status)
		return d
	}
	// The replay record names who actually presented. If
	// that is not the accessed-as identity, Input labels
	// cannot relabel e.g. the owner's own response into a
	// cross-identity proof.
	if presented := strings.TrimSpace(res.AccessedAs); presented != "" &&
		!sameIdentity(presented, accessedAs) {
		d.Verdict, d.Rule = Inconclusive, RuleSameIdentity
		d.Reason = fmt.Sprintf("replay was presented as %q, not accessed-as %q; identity binding mismatch, no judgement", presented, accessedAs)
		return d
	}
	// The exchange itself is tagged with the identity it
	// was recorded under, and the result names the
	// original owner. Either contradicting the Input
	// labels is the same relabelling hole one field
	// over: an exchange tagged as the owner, with
	// Result.AccessedAs left empty, confirmed as the
	// attacker's read (wave3 lane A).
	if tagged := strings.TrimSpace(res.Exchange.IdentityLabel); tagged != "" &&
		!sameIdentity(tagged, accessedAs) {
		d.Verdict, d.Rule = Inconclusive, RuleSameIdentity
		d.Reason = fmt.Sprintf("exchange was recorded under identity %q, not accessed-as %q; identity binding mismatch, no judgement", tagged, accessedAs)
		return d
	}
	if recordedOwner := strings.TrimSpace(res.OwnerLabel); recordedOwner != "" &&
		!sameIdentity(recordedOwner, ownerLabel) {
		d.Verdict, d.Rule = Inconclusive, RuleSameIdentity
		d.Reason = fmt.Sprintf("replay record names owner %q, not owner label %q; identity binding mismatch, no judgement", recordedOwner, ownerLabel)
		return d
	}

	// A body recorded beside a status that carries no
	// body (1xx interim, 204/205, 304) is an inconsistent
	// record — merged or fabricated evidence — however
	// strong the marker inside it looks (review
	// 2026-12-26). A 403 error body still leaks and
	// still confirms below.
	if strings.TrimSpace(body) != "" &&
		(status < 200 || status == 204 || status == 205 || status == 304) {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = fmt.Sprintf("status %d carries no response body, but a body was recorded; inconsistent evidence record, cannot judge", status)
		return d
	}
	// A HEAD response likewise carries no body by
	// definition, whatever the status: a marker in a
	// recorded HEAD body is merged/fabricated evidence
	// of the same shape (wave3 lane A).
	if strings.TrimSpace(body) != "" &&
		strings.EqualFold(strings.TrimSpace(res.Exchange.Method), "HEAD") {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = "HEAD response carries no body, but a body was recorded; inconsistent evidence record, cannot judge"
		return d
	}

	// Judge the charset the server served (lane H):
	// sharing declarations and field paths parse the
	// decoded view, not NUL-riddled bytes.
	body = decodeUTF16View(body)

	// A downgraded proof (shared/reflected/public) does not
	// mask a second, clean proof in the same body: record
	// the first downgrade and keep scanning; it decides
	// only when nothing clean confirms.
	var downgrade *Decision
	noteDowngrade := func(dd Decision) {
		if downgrade == nil {
			cp := dd
			downgrade = &cp
		}
	}

	// Canary evidence first: strongest proof, checked
	// even on non-2xx (a 403 that leaks the marker in an
	// error body still leaked private content).
	if in.Registry != nil {
		for _, marker := range bodyMarkers(body) {
			owner, ok := in.Registry.OwnerOf(marker)
			if !ok || !sameIdentity(owner, ownerLabel) ||
				sameIdentity(owner, accessedAs) {
				continue
			}
			dd := d
			matcher := newControlMatcher(marker)
			decl := sharingForNeedle(body, marker)
			declPublic, declShared := decl.grants(accessedAs)
			switch {
			case reflectedInRequest(res, marker) ||
				matcher.controlContains(in.NegativeControlBody):
				dd.Verdict, dd.Rule = Inconclusive, RuleReflectedInput
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "canary marker is reflected from request input (negative control echoed it); match proves nothing"
				noteDowngrade(dd)
				continue
			case matcher.controlContains(in.UnauthenticatedBody):
				dd.Verdict, dd.Rule = Inconclusive, RulePublicAccess
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "canary marker visible without any credentials: public access / broken auth, not BOLA"
				noteDowngrade(dd)
				continue
			case inBaselineMatcher(matcher, in.BaselineBodies):
				dd.Verdict, dd.Rule = Inconclusive, RuleSharedBaseline
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = fmt.Sprintf("owner canary also appears in %s baseline traffic (shared object?)", accessedAs)
				noteDowngrade(dd)
				continue
			case decl.Ambiguous:
				dd.Verdict, dd.Rule = Inconclusive, RuleStateAmbiguous
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "response body is parser-ambiguous JSON (duplicate keys or trailing data); which object was served depends on the reader, so the marker match cannot confirm"
				noteDowngrade(dd)
				continue
			case declPublic:
				dd.Verdict, dd.Rule = Inconclusive, RulePublicAccess
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "canary object declares itself public in the response; public access, not BOLA"
				noteDowngrade(dd)
				continue
			case declShared:
				dd.Verdict, dd.Rule = Inconclusive, RuleSharedBaseline
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = fmt.Sprintf("canary object declares itself shared with %s in the response; a sharee receiving it is legitimate access, not BOLA", accessedAs)
				noteDowngrade(dd)
				continue
			case in.NegativeControlFailed || in.UnauthenticatedFailed:
				dd.Verdict, dd.Rule = Inconclusive, RuleControlFailed
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "reflection/public control could not be judged; reflected or public access cannot be ruled out"
				noteDowngrade(dd)
				continue
			}
			d.Verdict, d.Rule, d.Class = Confirmed, RuleCanaryMarker, ClassObjectRead
			d.MarkerHash = canary.Hash(marker)
			d.FieldPath = MarkerFieldPath(body, marker)
			d.Reason = fmt.Sprintf("%s received a response containing %s's canary marker (sha256 %s)",
				accessedAs, ownerLabel, d.MarkerHash)
			if d.FieldPath != "" {
				d.Reason += " at " + d.FieldPath
			}
			return d
		}
	}

	// Owner-only private values next.
	for _, pv := range sortedPrivate(in.PrivateValues) {
		pv.Field = sanitizeFieldText(strings.TrimSpace(pv.Field))
		pv.Value = strings.TrimSpace(pv.Value)
		// Same distinctiveness bar as extraction: a
		// fieldless, placeholder, periodic or low-entropy
		// value, or one embedding a canary marker (which
		// would bypass the canary branch's controls), is
		// not owner-private proof however it was supplied.
		if pv.Field == "" || len(pv.Value) < MinPrivateValueLen ||
			weakValueShape(pv.Value) ||
			len(canary.FindMarkers(pv.Value)) > 0 ||
			len(canary.FindMarkers(strings.ToLower(pv.Value))) > 0 ||
			!containsValue(body, pv.Value) {
			continue
		}
		// Same controls as the canary branch: a private
		// value echoed by the negative control is
		// reflection, and one visible unauthenticated is
		// public access — neither proves BOLA. (Gap found
		// by hardening tests 2026-12-15: this branch
		// previously checked only the baseline.)
		dd := d
		matcher := newControlMatcher(pv.Value)
		decl := sharingForNeedle(body, pv.Value)
		declPublic, declShared := decl.grants(accessedAs)
		switch {
		case reflectedInRequest(res, pv.Value) ||
			matcher.controlContains(in.NegativeControlBody):
			dd.Verdict, dd.Rule = Inconclusive, RuleReflectedInput
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("private value of field %q is reflected from request input (negative control echoed it); match proves nothing", pv.Field)
			noteDowngrade(dd)
			continue
		case matcher.controlContains(in.UnauthenticatedBody):
			dd.Verdict, dd.Rule = Inconclusive, RulePublicAccess
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("private value of field %q visible without any credentials: public access / broken auth, not BOLA", pv.Field)
			noteDowngrade(dd)
			continue
		case inBaselineMatcher(matcher, in.BaselineBodies):
			dd.Verdict, dd.Rule = Inconclusive, RuleSharedBaseline
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("private value of field %q also appears in %s baseline traffic", pv.Field, accessedAs)
			noteDowngrade(dd)
			continue
		case decl.Ambiguous:
			dd.Verdict, dd.Rule = Inconclusive, RuleStateAmbiguous
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("response body is parser-ambiguous JSON (duplicate keys or trailing data); which object was served depends on the reader, so the private field %q match cannot confirm", pv.Field)
			noteDowngrade(dd)
			continue
		case declPublic:
			dd.Verdict, dd.Rule = Inconclusive, RulePublicAccess
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("object carrying private field %q declares itself public in the response; public access, not BOLA", pv.Field)
			noteDowngrade(dd)
			continue
		case declShared:
			dd.Verdict, dd.Rule = Inconclusive, RuleSharedBaseline
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("object carrying private field %q declares itself shared with %s in the response; a sharee receiving it is legitimate access, not BOLA", pv.Field, accessedAs)
			noteDowngrade(dd)
			continue
		case in.NegativeControlFailed || in.UnauthenticatedFailed:
			dd.Verdict, dd.Rule = Inconclusive, RuleControlFailed
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("reflection/public control could not be judged; reflected or public access to field %q cannot be ruled out", pv.Field)
			noteDowngrade(dd)
			continue
		}
		d.Verdict, d.Rule, d.Class = Confirmed, RulePrivateValue, ClassObjectRead
		d.Field = pv.Field
		// Bind the proof by hash so evidence packs can be
		// built for private-value findings (live crAPI
		// 2026-12-16); raw value never stored.
		d.MarkerHash = canary.Hash(pv.Value)
		d.Reason = fmt.Sprintf("%s received %s's private value for field %q",
			accessedAs, ownerLabel, pv.Field)
		return d
	}

	if downgrade != nil {
		return *downgrade
	}

	// Header-only proof (lane H): the marker/private
	// value rode in a recorded response header (Location,
	// Content-Disposition, ETag) while the body stayed
	// clean. The controls are body-only, so this cannot
	// confirm — but judging it NOT_CONFIRMED would call
	// a header leak enforced. INCONCLUSIVE, never clean.
	for _, h := range res.Exchange.ResponseHeaders {
		if !h.Present || h.Value == "" {
			continue
		}
		if in.Registry != nil {
			for _, marker := range bodyMarkers(h.Value) {
				owner, ok := in.Registry.OwnerOf(marker)
				if ok && sameIdentity(owner, ownerLabel) &&
					!sameIdentity(owner, accessedAs) &&
					!reflectedInRequest(res, marker) {
					d.Verdict, d.Rule = Inconclusive, RuleUnproven2xx
					d.MarkerHash = canary.Hash(marker)
					d.Reason = "owner canary marker appears in a response header, not the body; body-only controls cannot judge a header leak — capture header controls and re-run"
					return d
				}
			}
		}
		for _, pv := range in.PrivateValues {
			value := strings.TrimSpace(pv.Value)
			if len(value) >= MinPrivateValueLen &&
				containsValue(h.Value, value) &&
				!reflectedInRequest(res, value) {
				d.Verdict, d.Rule = Inconclusive, RuleUnproven2xx
				d.Field = sanitizeFieldText(strings.TrimSpace(pv.Field))
				d.Reason = "owner private value appears in a response header, not the body; body-only controls cannot judge a header leak — capture header controls and re-run"
				return d
			}
		}
	}

	if status >= 200 && status < 300 && len(in.ObjectID) >= 4 &&
		jsonIDFieldEquals(body, in.ObjectID) && !inBaseline(in.ObjectID, in.BaselineBodies) {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleObjectNoMarker, ClassFieldStripped
		d.Reason = fmt.Sprintf("%s received %s's object %q with private fields stripped (field-level enforcement); object-level access unproven as a data leak", accessedAs, ownerLabel, in.ObjectID)
		return d
	}

	switch {
	case status >= 400 && status < 500 &&
		(systematicWriteRefusalBody(body) ||
			writeAuthChallenge(res.Exchange.ResponseHeaders)):
		// A refusal status wearing a systematic body is
		// still systematic: 403 "session has ended" is an
		// expired B session, not an authorization
		// decision, and repeats on the second run
		// (review 2026-12-26). Any canary/private leak
		// in such a body already confirmed above.
		d.Verdict, d.Rule = Inconclusive, RuleSystematicRefusal
		d.Reason = fmt.Sprintf("status %d response is a systematic refusal shape (session/token expiry, throttling, login bounce or auth challenge); authorization was never judged — re-authenticate/retry and re-run", status)
	case (status == 403 || status == 404) && in.OwnerStatus != 0 &&
		(in.OwnerStatus < 200 || in.OwnerStatus >= 300):
		// Review 2026-12-27: a refusal beside a failed
		// owner baseline proves nothing — the object may
		// be gone for everyone, or the owner session dead.
		d.Verdict, d.Rule = Inconclusive, RuleControlFailed
		d.Reason = fmt.Sprintf("owner baseline did not succeed (status %d), so cross-identity refusal %d cannot be judged as enforcement", in.OwnerStatus, status)
	case status == 403 || status == 404:
		d.Verdict, d.Rule = NotConfirmed, RuleRefused
		d.Reason = fmt.Sprintf("access refused with status %d and no private data in body", status)
	case isRefusal4xx(status) && in.OwnerStatus >= 200 && in.OwnerStatus < 300:
		d.Verdict, d.Rule = NotConfirmed, RuleRefused
		d.Reason = fmt.Sprintf("owner baseline succeeded (%d) but cross-identity request refused with status %d and no private data in body", in.OwnerStatus, status)
	case status >= 500:
		d.Verdict, d.Rule = Inconclusive, RuleServerError
		d.Reason = fmt.Sprintf("server error status %d; cannot judge access control", status)
	case status >= 300 && status < 400:
		d.Verdict, d.Rule = Inconclusive, RuleRedirect
		d.Reason = fmt.Sprintf("redirect status %d not followed; cannot judge", status)
	case systematicRefusalStatus(status):
		// 401 session expiry (the write path already
		// treats it systematic; read judging it refused
		// let an expired B session "confirm enforcement"
		// twice), proxy-auth / throttling / misdirected /
		// too-early / request-shape: the endpoint never
		// judged authorization and the shape repeats on
		// the second run.
		d.Verdict, d.Rule = Inconclusive, RuleSystematicRefusal
		d.Reason = fmt.Sprintf("systematic refusal status %d (proxy auth, throttling or misdirected request cannot be excluded); authorization was never judged — retry and re-run", status)
	case status >= 200 && status < 300 && strings.TrimSpace(body) == "":
		d.Verdict, d.Rule = Inconclusive, RuleEmptyResponse
		d.Reason = "empty 2xx response: silent enforcement and empty object look identical"
	case status >= 200 && status < 300 &&
		(systematicWriteRefusalBody(body) ||
			writeAuthChallenge(res.Exchange.ResponseHeaders)):
		// Soft-200 systematic refusal: session/token
		// expiry, throttling, login page/redirect or an
		// auth challenge wearing a 200. No private data
		// here is not proof of enforcement — B may never
		// have been authenticated (lane A).
		d.Verdict, d.Rule = Inconclusive, RuleSystematicRefusal
		d.Reason = "2xx response is a systematic refusal shape (session/token expiry, throttling, login bounce or auth challenge); authorization was never judged — re-authenticate/retry and re-run"
	case status >= 200 && status < 300 && writeRefusalShape(body):
		// Soft-200 genuine refusal envelope (forbidden /
		// permission denied / GraphQL FORBIDDEN): B was
		// authenticated and refused, at HTTP 200.
		d.Verdict, d.Rule = NotConfirmed, RuleRefused
		d.Reason = "2xx response is a refusal envelope with no owner canary and no owner private value; access refused at HTTP 200"
	case status >= 200 && status < 300:
		// Autorize would flag this "Bypassed!" on
		// similarity. Without canary/private-value
		// evidence it proves nothing.
		d.Verdict, d.Rule = NotConfirmed, RuleNoPrivateData
		d.Reason = "2xx response contains no owner canary and no owner private value"
	default:
		d.Verdict, d.Rule = Inconclusive, RuleUnproven2xx
		d.Reason = fmt.Sprintf("unexpected status %d", status)
	}
	return d
}

// isRefusal4xx lists client-error statuses that, against
// a known-good owner baseline, mean the server refused
// this identity rather than the request shape: 400 (Juice
// Shop's anti-IDOR guard), 405, 406, 409, 410, 422.
// 408/429 stay inconclusive (transient), as do 5xx.
func isRefusal4xx(status int) bool {
	switch status {
	case 400, 405, 406, 409, 410, 422:
		return true
	}
	return false
}

// ConfirmTwice combines two independent runs of the same
// replay. Reportable requires BOTH runs CONFIRMED; a
// single confirmation stays a candidate, and any
// disagreement is inconclusive (flaky enforcement or
// dynamic content — investigate, don't report).
func ConfirmTwice(first, second Decision) Decision {
	out := first
	switch {
	case (first.Verdict == Confirmed && !distinctIdentities(first.OwnerLabel, first.AccessedAs)) ||
		(second.Verdict == Confirmed && !distinctIdentities(second.OwnerLabel, second.AccessedAs)):
		// A self-access "confirmation" is not a finding,
		// however often it reproduces.
		out.Verdict = Inconclusive
		out.Rule = RuleSameIdentity
		out.Reportable = false
		out.Reproductions = 0
		out.Reason = "confirmed run names the same identity as owner and accessed-as; not reportable"
	case first.Verdict == Confirmed && second.Verdict == Confirmed &&
		(strings.TrimSpace(first.OwnerLabel) != strings.TrimSpace(second.OwnerLabel) ||
			strings.TrimSpace(first.AccessedAs) != strings.TrimSpace(second.AccessedAs) ||
			first.Class == "" || second.Class == "" || first.Class != second.Class ||
			first.Rule == "" || second.Rule == "" || first.Rule != second.Rule ||
			first.Field != second.Field || first.FieldPath != second.FieldPath ||
			labelHasControls(first.OwnerLabel) || labelHasControls(first.AccessedAs) ||
			labelHasControls(second.OwnerLabel) || labelHasControls(second.AccessedAs) ||
			!validConfirmedRuleClass(first) || !validConfirmedRuleClass(second) ||
			!markerBound(first, second)):
		// Two different findings do not reproduce each
		// other: a delete + an alter, or different
		// identities/classes/rules/markers, is not a
		// second clean run. An empty class/rule/marker
		// binds nothing, so it cannot reproduce either.
		out.Verdict = Inconclusive
		out.Rule = RuleUnproven2xx
		out.Reportable = false
		out.Reproductions = 1
		out.Reason = "confirmed twice but not the same finding (owner/accessed-as/class/rule/field/field-path/marker differ, unbound, or rule/class cannot confirm); not reportable"
	case first.Verdict == Confirmed && second.Verdict == Confirmed:
		out.Reportable = true
		out.Reproductions = 2
		out.Reason = first.Reason + "; reproduced on second clean run"
	case first.Verdict == Confirmed || second.Verdict == Confirmed:
		out.Verdict = Inconclusive
		out.Rule = RuleUnproven2xx
		out.Reportable = false
		out.Reproductions = 1
		out.Reason = fmt.Sprintf("confirmed once (%s / %s) but not reproduced; not reportable",
			first.Verdict, second.Verdict)
	default:
		out.Reportable = false
		out.Reproductions = 0
		if first.Verdict == NotConfirmed && second.Verdict == NotConfirmed &&
			strings.TrimSpace(first.OwnerLabel) == strings.TrimSpace(second.OwnerLabel) &&
			strings.TrimSpace(first.AccessedAs) == strings.TrimSpace(second.AccessedAs) &&
			distinctIdentities(first.OwnerLabel, first.AccessedAs) {
			out.Verdict, out.Rule = NotConfirmed, first.Rule
			out.Reason = first.Reason + "; confirmed enforced on second run"
		} else if first.Verdict == Inconclusive && second.Verdict == Inconclusive &&
			first.Rule == second.Rule && first.Rule != "" {
			// Preserve the downgrade rule/reason (shared
			// baseline, reflected input, public access):
			// erasing it to a generic "no confirmation"
			// hides why the proof was rejected.
			out.Verdict, out.Rule = Inconclusive, first.Rule
			out.Reason = first.Reason + "; same on second run"
		} else {
			out.Verdict = Inconclusive
			out.Reason = fmt.Sprintf("no confirmation in either run (%s / %s)",
				first.Verdict, second.Verdict)
		}
	}
	return out
}

// markerBound reports whether two confirmed runs are
// bound to the same proof object: identical non-empty
// marker hashes, or — for markerless private-value
// proofs (BFLA), which carry no hash — the same
// non-empty bound field.
// validProofHashShape reports whether s is a non-empty
// hex string, the shape every proof hash in the system
// carries (canary.Hash is SHA-256 hex; bfla's
// validProofHash deliberately does not pin length, so
// short hex hashes in older records still bind).
// Anything else ("x", a padded or punctuated string)
// is not a hash and binds nothing: two forged
// decisions sharing MarkerHash "x" reproduced each
// other into a reportable finding (wave3 lane A).
func validProofHashShape(s string) bool {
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

func markerBound(first, second Decision) bool {
	if first.MarkerHash != "" || second.MarkerHash != "" {
		// Hex case is spelling, not identity (every bound
		// check EqualFolds it); a respelled hash still binds.
		return validProofHashShape(first.MarkerHash) &&
			validProofHashShape(second.MarkerHash) &&
			strings.EqualFold(first.MarkerHash, second.MarkerHash)
	}
	return first.Field != "" && first.Field == second.Field &&
		!labelHasControls(first.Field)
}

// validConfirmedRuleClass reports whether a decision's
// rule/class pair is one a confirming judge can actually
// produce. A refusal/downgrade rule beside CONFIRMED, or
// a delete rule on a read class, is an inconsistent
// record, not a finding. The function-level rules are
// internal/bfla's (duplicated as literals: bfla imports
// this package).
func validConfirmedRuleClass(d Decision) bool {
	switch d.Class {
	case ClassObjectRead:
		return d.Rule == RuleCanaryMarker || d.Rule == RulePrivateValue
	case ClassObjectWrite, ClassStateTransition:
		return d.Rule == RuleStateAltered
	case ClassObjectDelete:
		return d.Rule == RuleStateDeleted || d.Rule == RuleStateAltered
	case ClassFunctionLevel:
		return d.Rule == "function_privileged_proof" ||
			d.Rule == "function_state_effect_verified"
	}
	return false
}

// reportableFinding is the shared Finding gate: the
// Reportable flag alone never mints a finding. The
// decision must be CONFIRMED, reproduced at least twice,
// name two distinct identities, and carry one of the
// classes the projection is for (a cache leak or a
// field-stripped read is never a BOLA finding).
func reportableFinding(d Decision, classes ...Class) bool {
	if !d.Reportable || d.Verdict != Confirmed || d.Reproductions < 2 ||
		!distinctIdentities(d.OwnerLabel, d.AccessedAs) ||
		labelHasControls(d.OwnerLabel) || labelHasControls(d.AccessedAs) ||
		labelHasControls(d.Field) ||
		!validConfirmedRuleClass(d) ||
		(d.MarkerHash != "" && !validProofHashShape(d.MarkerHash)) ||
		(d.MarkerHash == "" && strings.TrimSpace(d.Field) == "") {
		return false
	}
	for _, c := range classes {
		if d.Class == c {
			return true
		}
	}
	return false
}

// Finding projects a reportable decision into the core
// Finding model. It returns ok=false for anything not
// reportable — nothing becomes a Finding any other way.
func (d Decision) Finding(endpoint string) (models.Finding, bool) {
	if strings.TrimSpace(endpoint) == "" ||
		!reportableFinding(d, ClassObjectRead, ClassFunctionLevel) {
		return models.Finding{}, false
	}
	title := fmt.Sprintf("BOLA: %s accessed %s's private object", d.AccessedAs, d.OwnerLabel)
	if d.Class == ClassFunctionLevel {
		title = fmt.Sprintf("BFLA: %s (low-privilege) achieved a privileged function reserved for %s", d.AccessedAs, d.OwnerLabel)
	}
	return models.Finding{
		Title:         title,
		OwnerLabel:    d.OwnerLabel,
		AccessedAs:    d.AccessedAs,
		Endpoint:      endpoint,
		Reproductions: d.Reproductions,
	}, true
}

// reflectedInRequest reports whether needle was carried
// by the request itself — URL, body, or any recorded
// request header value (Referer and custom echo headers
// reflect just as query parameters do).
func reflectedInRequest(res replay.Result, needle string) bool {
	m := newControlMatcher(needle)
	if m.controlContains(res.Exchange.URL) ||
		m.controlContains(res.Exchange.RequestBody) {
		return true
	}
	for _, h := range res.Exchange.RequestHeaders {
		if h.Present && m.controlContains(h.Value) {
			return true
		}
	}
	return false
}

func inBaseline(needle string, bodies []string) bool {
	return inBaselineMatcher(newControlMatcher(needle), bodies)
}

// inBaselineMatcher scans baseline bodies with a matcher
// built once: encoded spellings are needle-derived, so
// regenerating them per body made a 256-body baseline
// cost ~70ms per Judge (wave 14C benchmark).
func inBaselineMatcher(m valueMatcher, bodies []string) bool {
	for _, b := range bodies {
		if m.controlContains(b) {
			return true
		}
	}
	return false
}

// maxDecodeBytes bounds the decoded-variant matching
// below: a body larger than this is matched raw and by
// encoded-needle spellings only (wave 14C), so a hostile
// or pathological body cannot make the oracle allocate
// unbounded decoded copies — and padding a control body
// past the bound cannot evade a downgrade.
const maxDecodeBytes = 4 << 20

// ContainsValue reports whether needle occurs in
// haystack in any spelling the oracle judges as the same
// value (see containsValue). Callers probing reflection
// or public access with a deciding value use it so the
// probe selection sees encoded leaks too (wave 14C).
func ContainsValue(haystack, needle string) bool {
	return containsValue(haystack, needle)
}

// ContainsControlValue is the broader downgrade-only
// matching for reflection/public/baseline controls (see
// controlContains).
func ContainsControlValue(haystack, needle string) bool {
	return controlContains(haystack, needle)
}

// containsValue reports whether needle occurs in haystack
// raw or in a decoded spelling of it: percent-encoded
// (alice%40lab.local, repeatedly), form-encoded (+ for
// space), JSON-escaped ("alice\u0040lab.local" inside a
// JSON string), literal escapes in plain text, HTML
// entities, quoted-printable, fullwidth/zero-width
// spellings, or a whole-value base64/hex encoding of the
// needle (wave 14C: an API that serves the field encoded
// still served the field). Reflection and baseline
// controls must see the same spellings the leak check
// sees, or an encoded echo confirms and an encoded
// baseline fails to downgrade.
//
// An email-shaped needle must match as a whole mailbox:
// alice@lab.local inside malice@lab.local or
// alice@lab.local.evil.test is a different address, not
// the owner's value. Free-text occurrences ("contact
// alice@lab.local please") still match.
func containsValue(haystack, needle string) bool {
	return newValueMatcher(needle).contains(haystack)
}

// valueMatcher precomputes a needle's encoded spellings
// once so scanning many haystacks (baseline bodies,
// request parts) does not regenerate them per body. The
// email-shape verdicts and case forms are precomputed for
// the same reason (perf sweep 2026-12-23): valueOccurs
// used to re-run the anchored emailShape regex on the
// needle for every haystack and decoded variant — with a
// canary marker needle that regex backtracks over every
// hyphenated segment, and it was the top cost in
// BenchmarkJudgeWave14CControls (256 baseline bodies).
type valueMatcher struct {
	needle         string
	lower          string
	upper          string
	fold           bool
	email          bool
	lowerEmail     bool
	spellings      []string
	lowerSpellings []string
	upperSpellings []string
}

func newValueMatcher(needle string) valueMatcher {
	lower := strings.ToLower(needle)
	email := emailShape.MatchString(needle)
	m := valueMatcher{needle: needle, lower: lower,
		upper: strings.ToUpper(needle),
		// A canary marker or an email mailbox spelled in
		// a different case is the same proof object
		// (servers normalise case); generic private
		// values stay case-sensitive as proof.
		fold:  canary.Valid(needle) || email,
		email: email,
		// The lowercased needle is judged on its own
		// shape, as valueOccurs judged it before: a
		// fold variant (K) can lower into an
		// email-shaped spelling the raw needle is not.
		lowerEmail: emailShape.MatchString(lower)}
	if len(needle) >= 4 {
		m.spellings = encodedSpellings(needle)
	}
	return m
}

func newControlMatcher(needle string) valueMatcher {
	m := newValueMatcher(needle)
	if len(needle) >= 4 && (m.lower != needle || m.upper != needle) {
		m.lowerSpellings = encodedSpellings(m.lower)
		m.upperSpellings = encodedSpellings(m.upper)
	}
	return m
}

func (m valueMatcher) contains(haystack string) bool {
	return m.containsMode(haystack, true)
}

// containsMode is contains with the proof boundary on or
// off. Proof matching is bounded: an occurrence glued into
// a longer value is a different value, in raw and encoded
// spellings alike (review 2026-12-28: hex/percent spellings
// are bytewise, so the spelling of "Alice Smith" is a
// prefix of the spelling of "Alice Smithson" and confirmed
// it). Control matching stays unbounded — downgrade-only,
// the broader net can only cost a finding.
func (m valueMatcher) containsMode(haystack string, bounded bool) bool {
	if m.needle == "" {
		return false
	}
	if spellingsOccur(haystack, m.needle, m.spellings, bounded, m.email) {
		return true
	}
	for _, variant := range decodedVariants(haystack) {
		if m.fold {
			if valueOccursShape(strings.ToLower(variant), m.lower, m.lowerEmail, bounded) {
				return true
			}
			continue
		}
		if valueOccursShape(variant, m.needle, m.email, bounded) {
			return true
		}
	}
	return false
}

func spellingsOccur(haystack, needle string, spellings []string, bounded, email bool) bool {
	if spellingsOccurIn(haystack, needle, spellings, bounded, email) {
		return true
	}
	// MIME-wrapped encoded spelling (lane H): line
	// breaks split the encoding, so also search the
	// whitespace-joined text — the join the control
	// side already applies. Only encoded spellings
	// search the joined text, and halves separated by
	// other content still cannot combine.
	if strings.ContainsAny(haystack, "\r\n") && len(haystack) <= maxDecodeBytes {
		joined := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			}
			return r
		}, haystack)
		return spellingsOccurIn(joined, needle, spellings, bounded, email)
	}
	return false
}

func spellingsOccurIn(haystack, needle string, spellings []string, bounded, email bool) bool {
	if len(haystack) < len(needle) {
		return false
	}
	for _, spelling := range spellings {
		if spelling == "" || spelling == needle {
			continue
		}
		if !bounded {
			if strings.Contains(haystack, spelling) {
				return true
			}
			continue
		}
		for from := 0; from+len(spelling) <= len(haystack); {
			i := strings.Index(haystack[from:], spelling)
			if i < 0 {
				break
			}
			i += from
			// An encoded email spelling glued into a
			// longer mailbox ("x~alice%40lab.local") is
			// judged by the mailbox boundary, not the
			// generic token glue (review 2026-12-30).
			if email {
				if emailBoundaryOK(haystack, i, i+len(spelling)) {
					return true
				}
			} else if !gluedOccurrence(haystack, i, i+len(spelling)) {
				return true
			}
			from = i + 1
		}
	}
	return false
}

// gluedOccurrence reports whether the occurrence at
// [start,end) is glued into a longer token: a letter/digit
// (any script, fullwidth included) or underscore directly
// beside it, or a hyphen/dot joining it to a following or
// preceding alphanumeric ("Smith-Jones", "Smith.Jones").
// Sentence punctuation ("Smith.", "Smith's", "Smith - x")
// does not glue. A combining mark beside it modifies its
// edge letter ("Smith<U+0301>"), and a format/zero-width
// run joining it to another word ("Smith<ZWSP>Jones")
// hides the join rather than breaking it — both glue
// (review 2026-12-30: the raw spelling confirmed what
// the folded spelling correctly rejected).
func gluedOccurrence(s string, start, end int) bool {
	if start > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:start])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) ||
			unicode.Is(unicode.Me, r) {
			return true
		}
		if (r == '-' || r == '.') && start-size > 0 {
			if before, _ := utf8.DecodeLastRuneInString(s[:start-size]); unicode.IsLetter(before) || unicode.IsDigit(before) {
				return true
			}
		}
		if isZeroWidthRune(r) || unicode.Is(unicode.Cf, r) {
			rest := s[:start-size]
			for len(rest) > 0 {
				b, bsize := utf8.DecodeLastRuneInString(rest)
				if !isZeroWidthRune(b) && !unicode.Is(unicode.Cf, b) {
					if unicode.IsLetter(b) || unicode.IsDigit(b) {
						return true
					}
					break
				}
				rest = rest[:len(rest)-bsize]
			}
		}
	}
	if end < len(s) {
		r, size := utf8.DecodeRuneInString(s[end:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) ||
			unicode.Is(unicode.Me, r) {
			return true
		}
		if (r == '-' || r == '.') && end+size < len(s) {
			if after, _ := utf8.DecodeRuneInString(s[end+size:]); unicode.IsLetter(after) || unicode.IsDigit(after) {
				return true
			}
		}
		if isZeroWidthRune(r) || unicode.Is(unicode.Cf, r) {
			rest := s[end+size:]
			for len(rest) > 0 {
				a, asize := utf8.DecodeRuneInString(rest)
				if !isZeroWidthRune(a) && !unicode.Is(unicode.Cf, a) {
					if unicode.IsLetter(a) || unicode.IsDigit(a) {
						return true
					}
					break
				}
				rest = rest[asize:]
			}
		}
	}
	return false
}

// controlContains is downgrade-only matching, broader
// than proof matching (wave 14C): a generic private
// value a control carries case-normalised (a lower-cased
// address in bob's baseline, an upper-cased echo in the
// negative control) is the same data, so it kills the
// proof — while that case variant alone in the replay
// body still does not confirm, because generic values
// stay case-sensitive as proof. Encodings of the
// case-variants count too.
func controlContains(haystack, needle string) bool {
	return newControlMatcher(needle).controlContains(haystack)
}

func (m valueMatcher) controlContains(haystack string) bool {
	if m.containsMode(haystack, false) {
		return true
	}
	if len(haystack) <= maxDecodeBytes && m.controlSpellingContains(haystack) {
		return true
	}
	if m.controlTokenContains(haystack) {
		return true
	}
	if m.lower == m.needle && m.upper == m.needle {
		return false // no case to fold (digits/punctuation)
	}
	if spellingsOccur(haystack, m.lower, m.lowerSpellings, false, m.lowerEmail) ||
		spellingsOccur(haystack, m.upper, m.upperSpellings, false, m.email) {
		return true
	}
	for _, variant := range decodedVariants(haystack) {
		if valueOccursShape(strings.ToLower(variant), m.lower, m.lowerEmail, false) {
			return true
		}
	}
	return false
}

// controlTokenContains is the downgrade-only wrapped-blob
// scan (review 2026-12-30): the proof side decodes a
// base64/hex blob wrapping the marker with other data
// (bodyMarkers), but the controls only searched
// whole-value spellings, so a negative control echoing
// the marker inside such a blob — or double-encoded, or
// MIME-wrapped across lines — did not downgrade and the
// raw replay confirmed. Decoding candidate tokens here
// restores the symmetry; it can only cost a finding.
// Bounded like encodedTokenMarkers: token length, total
// token bytes and recursion depth are capped.
func (m valueMatcher) controlTokenContains(haystack string) bool {
	if len(m.needle) < 4 {
		return false
	}
	budget := 1 << 20
	if m.controlTokenScan(haystack, 0, &budget) {
		return true
	}
	// MIME-wrapped blob: the line breaks split the token,
	// so also scan the separator-joined text (the same
	// join controlSpellingContains applies). Gated on a
	// newline so ordinary single-line bodies pay no join.
	if len(haystack) <= maxDecodeBytes &&
		strings.ContainsAny(haystack, "\r\n") {
		joined := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n', ':':
				return -1
			}
			return r
		}, haystack)
		if joined != haystack {
			return m.controlTokenScan(joined, 0, &budget)
		}
	}
	return false
}

func (m valueMatcher) controlTokenScan(s string, depth int, budget *int) bool {
	// A token shorter than this cannot decode to the
	// needle (base64 expands 3 bytes to 4 chars), so
	// ordinary words are never decoded.
	minToken := (len(m.needle)*4 + 2) / 3
	if minToken < 12 {
		minToken = 12
	}
	for i := 0; i < len(s) && *budget > 0; {
		if !isEncodedTokenByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isEncodedTokenByte(s[j]) {
			j++
		}
		token := s[i:j]
		i = j
		if len(token) < minToken || len(token) > 8192 {
			continue
		}
		*budget -= len(token)
		for _, raw := range decodeEncodedToken(token) {
			decoded := string(raw)
			if strings.Contains(decoded, m.needle) ||
				(m.lower != m.needle && utf8.ValidString(decoded) &&
					strings.Contains(strings.ToLower(decoded), m.lower)) ||
				m.containsMode(decoded, false) {
				return true
			}
			// Double-encoded echo: the decoded text is
			// itself an encoded blob.
			if depth < 2 && m.controlTokenScan(decoded, depth+1, budget) {
				return true
			}
		}
	}
	return false
}

// controlSpellingContains is the downgrade-only
// spelling scan a reflecting endpoint plausibly echoes
// (review 2026-12-26): base64/hex wrapped or separated
// (newlines, spaces, colons), the value with whitespace
// runs collapsed, and a digit-heavy value (phone) with
// its separators re-spelled. Each was missed by the
// control matcher, so a reflected raw match confirmed.
// Downgrade-only: proof matching is unchanged, so the
// broader net can only cost a finding, never create one.
func (m valueMatcher) controlSpellingContains(haystack string) bool {
	// Wrapped/separated encodings: strip the separators
	// a wrapper inserts and search the encoded spellings
	// (and case variants) in the joined text.
	joined := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', ':':
			return -1
		}
		return r
	}, haystack)
	if joined != haystack {
		for _, spellings := range [][]string{m.spellings, m.lowerSpellings, m.upperSpellings} {
			for _, spelling := range spellings {
				if spelling != "" && strings.Contains(joined, spelling) {
					return true
				}
			}
		}
	}
	// Whitespace-collapsed value: "12  Rose\nStreet"
	// echoes "12 Rose Street".
	collapse := func(s string) string {
		return strings.Join(strings.Fields(s), " ")
	}
	if needle := collapse(m.needle); needle != "" &&
		strings.Contains(collapse(haystack), needle) {
		return true
	}
	// Re-separated digit-heavy value: a contiguous
	// digit/separator run whose digits equal the
	// needle's digits ("+92 300 123 4567" echoes
	// "+92-300-1234567"). Scattered digits elsewhere in
	// the body do not count.
	digits := func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if '0' <= s[i] && s[i] <= '9' {
				b.WriteByte(s[i])
			}
		}
		return b.String()
	}
	want := digits(m.needle)
	if len(want) < 7 || len(want)*2 < len(m.needle) {
		return false
	}
	for i := 0; i < len(haystack); {
		c := haystack[i]
		if !('0' <= c && c <= '9' || c == '+' || c == '(') {
			i++
			continue
		}
		j := i
		for j < len(haystack) {
			c = haystack[j]
			if '0' <= c && c <= '9' || c == '+' || c == '(' || c == ')' ||
				c == '-' || c == '.' || c == ' ' {
				j++
				continue
			}
			break
		}
		if digits(haystack[i:j]) == want {
			return true
		}
		i = j
	}
	return false
}

// encodedSpellings renders needle in the encodings a
// transforming endpoint plausibly serves or echoes:
// base64 (std/url, padded or not), hex, percent (once to
// thrice, for the non-unreserved bytes), HTML entities
// (decimal/hex/named, non-alphanumerics), literal escapes
// (\uXXXX, \xXX, octal), quoted-printable and fullwidth.
// Arbitrary subsets (only the @ percent-encoded, say) are
// the decoded-variant path's job; these are the uniform
// spellings that path cannot reach in a large body.
func encodedSpellings(needle string) []string {
	raw := []byte(needle)
	out := []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		// Base32 (std/hex, padded or not, either case):
		// lane D taught soft200/fptriage this spelling
		// 2027-01-01, but the judge still missed it and
		// called the body enforced (lane H).
		base32.StdEncoding.EncodeToString(raw),
		base32.HexEncoding.EncodeToString(raw),
		base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw),
		base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(raw),
		strings.ToLower(base32.StdEncoding.EncodeToString(raw)),
		strings.ToLower(base32.HexEncoding.EncodeToString(raw)),
		fullwidthSpelling(needle),
	}
	percent := func(s string, upper bool) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			c := s[i]
			if isAlnumByte(c) || c == '-' || c == '_' || c == '.' || c == '~' {
				b.WriteByte(c)
			} else if upper {
				fmt.Fprintf(&b, "%%%02X", c)
			} else {
				fmt.Fprintf(&b, "%%%02x", c)
			}
		}
		return b.String()
	}
	p1 := percent(needle, true)
	out = append(out, p1, percent(needle, false),
		percent(p1, true), percent(percent(p1, true), true))
	var entityDec, entityHex, entityNamed, uni, hexEsc, octEsc, qp, qpLower strings.Builder
	for _, r := range needle {
		if ('0' <= r && r <= '9') || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') {
			for _, b := range []*strings.Builder{&entityDec, &entityHex, &entityNamed, &uni, &hexEsc, &octEsc, &qp, &qpLower} {
				b.WriteRune(r)
			}
			continue
		}
		fmt.Fprintf(&entityDec, "&#%d;", r)
		fmt.Fprintf(&entityHex, "&#x%x;", r)
		if named, ok := namedEntities[r]; ok {
			entityNamed.WriteString(named)
		} else {
			fmt.Fprintf(&entityNamed, "&#%d;", r)
		}
		fmt.Fprintf(&uni, `\u%04x`, r)
		for _, c := range []byte(string(r)) {
			fmt.Fprintf(&hexEsc, `\x%02x`, c)
			fmt.Fprintf(&octEsc, `\%03o`, c)
			fmt.Fprintf(&qp, "=%02X", c)
			fmt.Fprintf(&qpLower, "=%02x", c)
		}
	}
	out = append(out, entityDec.String(), entityHex.String(),
		entityNamed.String(), uni.String(), hexEsc.String(),
		octEsc.String(), qp.String(), qpLower.String())
	seen := map[string]bool{}
	deduped := out[:0]
	for _, spelling := range out {
		if spelling != "" && !seen[spelling] {
			seen[spelling] = true
			deduped = append(deduped, spelling)
		}
	}
	return deduped
}

var namedEntities = map[rune]string{
	'@': "&commat;", '-': "&hyphen;", '.': "&period;",
	'/': "&sol;", '_': "&lowbar;", '+': "&plus;",
	'=': "&equals;", ':': "&colon;", ';': "&semi;",
	',': "&comma;", '\'': "&apos;", '"': "&quot;",
	'<': "&lt;", '>': "&gt;", '&': "&amp;", ' ': "&nbsp;",
	'#': "&num;", '%': "&percnt;", '?': "&quest;",
	'(': "&lpar;", ')': "&rpar;",
}

// fullwidthSpelling renders ASCII needle characters in
// their fullwidth forms (wave 14C).
func fullwidthSpelling(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ':
			b.WriteRune('\u3000')
		case '!' <= r && r <= '~':
			b.WriteRune(r - '!' + '\uff01')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// foldSpellingVariant collapses fullwidth ASCII to ASCII
// and drops zero-width/format characters, so a marker or
// value split or widened by a transforming endpoint is
// contiguous again (wave 14C). Returns s unchanged when
// neither is present.
func foldSpellingVariant(s string) string {
	changed := false
	for _, r := range s {
		if ('\uff01' <= r && r <= '\uff5e') || r == '\u3000' || isZeroWidthRune(r) {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case isZeroWidthRune(r):
			// dropped
		case r == '\u3000':
			b.WriteByte(' ')
		case '\uff01' <= r && r <= '\uff5e':
			b.WriteRune(r - '\uff01' + '!')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isZeroWidthRune(r rune) bool {
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad',
		// Bidi/format controls split a marker or value
		// the same way zero-width chars do; a control
		// echo split by them was missed (review
		// 2026-12-26).
		'\u061c', '\u180e',
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
		'\u2066', '\u2067', '\u2068', '\u2069',
		'\u206a', '\u206b', '\u206c', '\u206d', '\u206e', '\u206f':
		return true
	}
	// Invisible fillers split a value the same way
	// (review 2026-12-30).
	return isInvisibleFiller(r)
}

// quotedPrintableDecode decodes =XX sequences and soft
// line breaks, repeatedly (bounded), leaving invalid
// sequences untouched (wave 14C).
func quotedPrintableDecode(s string) string {
	for round := 0; round < 3; round++ {
		var b strings.Builder
		b.Grow(len(s))
		changed := false
		for i := 0; i < len(s); i++ {
			if s[i] == '=' && i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(n))
					i += 2
					changed = true
					continue
				}
			}
			if s[i] == '=' && i+1 < len(s) && (s[i+1] == '\n' ||
				(s[i+1] == '\r' && i+2 < len(s) && s[i+2] == '\n')) {
				// Soft break: the value continues on the
				// next line with nothing inserted.
				if s[i+1] == '\r' {
					i++
				}
				i++
				changed = true
				continue
			}
			b.WriteByte(s[i])
		}
		s = b.String()
		if !changed {
			break
		}
	}
	return s
}

// valueOccursShape reports whether needle occurs in
// haystack, with the needle's email-shape verdict
// supplied by the caller, so a
// valueMatcher scanning many haystacks pays the regex
// once instead of per haystack (perf sweep 2026-12-23).
func valueOccursShape(haystack, needle string, email, bounded bool) bool {
	if !email {
		// Review 2026-12-27: bare substring matching
		// confirmed "Alice Smith" inside "Alice
		// Smithson" and "12 Rose Street" inside "112
		// Rose Street" — a different person/address.
		// Review 2026-12-28: the glue is not only ASCII
		// alphanumerics — "Smith-Jones", "Smith_Jones"
		// and "Smithé" are longer values too. An
		// occurrence glued on a side where the needle
		// itself ends in a letter/digit is a longer
		// value, not this one. Control matching passes
		// bounded=false (downgrade-only).
		if !bounded {
			return strings.Contains(haystack, needle)
		}
		first, _ := utf8.DecodeRuneInString(needle)
		last, _ := utf8.DecodeLastRuneInString(needle)
		wordEdge := func(r rune) bool {
			return unicode.IsLetter(r) || unicode.IsDigit(r)
		}
		for from := 0; from+len(needle) <= len(haystack); {
			i := strings.Index(haystack[from:], needle)
			if i < 0 {
				return false
			}
			i += from
			end := i + len(needle)
			leftGlued := wordEdge(first) && gluedOccurrence(haystack[:i+1], i, i+1)
			rightGlued := wordEdge(last) && gluedOccurrence(haystack[end-1:], 0, 1)
			if !leftGlued && !rightGlued {
				return true
			}
			from = i + 1
		}
		return false
	}
	for from := 0; from+len(needle) <= len(haystack); {
		i := strings.Index(haystack[from:], needle)
		if i < 0 {
			return false
		}
		i += from
		if emailBoundaryOK(haystack, i, i+len(needle)) {
			return true
		}
		from = i + 1
	}
	return false
}

// emailBoundaryOK reports whether the occurrence at
// [start,end) is a whole mailbox rather than a substring
// of a longer local part or domain. A sentence-final
// period ("…alice@lab.local.") does not extend the domain.
func emailBoundaryOK(s string, start, end int) bool {
	if start > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:start])
		if unicode.IsLetter(r) || unicode.IsDigit(r) ||
			strings.ContainsRune("._%+-", r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) ||
			unicode.Is(unicode.Me, r) {
			return false
		}
		// Atext neighbours that are also text delimiters
		// (~ ' # ! $ ^ ` { | }) glue only when they join
		// the mailbox to a preceding word ("x~alice@…"
		// is a different mailbox; " ~alice@…" and
		// "'alice@…'" are bounded). Delimiters that
		// routinely precede a whole mailbox in a body
		// (= / ? : &) never glue: "email=alice@…" and
		// "mailto:alice@…" are the owner's mailbox
		// (review 2026-12-30).
		if strings.ContainsRune("~'#!$^`{|}", r) && start-size > 0 {
			if before, _ := utf8.DecodeLastRuneInString(s[:start-size]); unicode.IsLetter(before) ||
				unicode.IsDigit(before) || strings.ContainsRune("._%+-", before) {
				return false
			}
		}
		if isZeroWidthRune(r) || unicode.Is(unicode.Cf, r) {
			rest := s[:start-size]
			for len(rest) > 0 {
				b, bsize := utf8.DecodeLastRuneInString(rest)
				if !isZeroWidthRune(b) && !unicode.Is(unicode.Cf, b) {
					if unicode.IsLetter(b) || unicode.IsDigit(b) {
						return false
					}
					break
				}
				rest = rest[:len(rest)-bsize]
			}
		}
	}
	if end < len(s) {
		r, size := utf8.DecodeRuneInString(s[end:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) ||
			unicode.Is(unicode.Me, r) {
			return false
		}
		// "_foo" after the domain is a longer identifier;
		// a bare trailing "_" is punctuation.
		if r == '_' && end+size < len(s) {
			if after, _ := utf8.DecodeRuneInString(s[end+size:]); unicode.IsLetter(after) || unicode.IsDigit(after) {
				return false
			}
		}
		if r == '.' && end+size < len(s) {
			if after, _ := utf8.DecodeRuneInString(s[end+size:]); unicode.IsLetter(after) || unicode.IsDigit(after) {
				return false
			}
		}
		if isZeroWidthRune(r) || unicode.Is(unicode.Cf, r) {
			rest := s[end+size:]
			for len(rest) > 0 {
				a, asize := utf8.DecodeRuneInString(rest)
				if !isZeroWidthRune(a) && !unicode.Is(unicode.Cf, a) {
					if unicode.IsLetter(a) || unicode.IsDigit(a) {
						return false
					}
					break
				}
				rest = rest[asize:]
			}
		}
	}
	return true
}

func isAlnumByte(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// bodyMarkers returns every canary marker in body, raw or
// in a decoded spelling (see containsValue), sorted and
// deduplicated. Whole-value base64/hex spellings are
// found by decoding candidate tokens (wave 14C): a field
// served encoded still served the marker.
func bodyMarkers(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range encodedTokenMarkers(body) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	// MIME-wrapped encoded marker (lane H): the line
	// breaks split the token, so also scan the
	// whitespace-joined text — the same join the
	// control side already applies, or a wrapped leak
	// judges enforced while a wrapped echo downgrades.
	// Only whitespace joins, so halves separated by
	// other content cannot combine, and the decoded
	// marker must still match exactly.
	if strings.ContainsAny(body, "\r\n") && len(body) <= maxDecodeBytes {
		joined := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			}
			return r
		}, body)
		for _, m := range encodedTokenMarkers(joined) {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	for _, variant := range decodedVariants(body) {
		found := canary.FindMarkers(variant)
		// Case-normalised spelling of the same marker.
		// The fold gate is exact (see
		// containsMarkerPrefixFold): without a
		// case-variant prefix, ToLower(variant) cannot
		// hold a marker, so skip the full-body copy.
		if containsMarkerPrefixFold(variant) {
			if lower := strings.ToLower(variant); lower != variant {
				found = append(found, canary.FindMarkers(lower)...)
			}
		}
		for _, m := range found {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

// encodedTokenMarkers decodes base64/hex candidate tokens
// in body and returns any canary markers inside them.
// Bounded: token length and total decoded bytes are
// capped, so a pathological body is a miss, not a stall.
func encodedTokenMarkers(body string) []string {
	const maxTokenLen = 8192
	const maxDecodedBytes = 1 << 20
	var out []string
	decoded := 0
	for i := 0; i < len(body) && decoded <= maxDecodedBytes; {
		if !isEncodedTokenByte(body[i]) {
			i++
			continue
		}
		j := i
		for j < len(body) && isEncodedTokenByte(body[j]) {
			j++
		}
		token := body[i:j]
		i = j
		if len(token) < 16 || len(token) > maxTokenLen {
			continue
		}
		decoded += len(token)
		// A marker is 44 chars; a token under 59 chars
		// decodes to at most 43 bytes (base64) or 29
		// (hex), so it cannot hold one — skip its decode
		// (budget accounting above stays as it was, so
		// the exhaustion point does not move).
		if len(token) < 59 {
			continue
		}
		for _, raw := range decodeEncodedToken(token) {
			str := string(raw)
			out = append(out, canary.FindMarkers(str)...)
			// ToLower on binary decoded bytes expands
			// every invalid byte to U+FFFD — that was
			// ~43% of CanonicalHash alloc space. The
			// fold gate is exact (see
			// containsMarkerPrefixFold).
			if containsMarkerPrefixFold(str) {
				if lower := strings.ToLower(str); lower != str {
					out = append(out, canary.FindMarkers(lower)...)
				}
			}
		}
	}
	return out
}

func isEncodedTokenByte(c byte) bool {
	return isAlnumByte(c) || c == '+' || c == '/' || c == '=' ||
		c == '-' || c == '_'
}

// decodeEncodedToken returns the distinct decodings of
// token (hex, then base64). Speed lane 2026-12-25: the
// old form tried all four base64 encodings, allocating a
// decoded copy per success — up to four identical copies
// for a plain token. Exactly one attempt can produce a
// distinct result: a token holding both std-only (+/)
// and URL-only (-_) chars fails every alphabet; with
// only one family's chars (or neither, where the
// alphabets agree) that family decides; padding (=)
// fails the raw encodings, no padding with len%4 != 0
// fails the padded ones, and no padding with len%4 == 0
// decodes identically under both. Callers dedupe
// (bodyMarkers) or boolean-test (sharingNeedleIn), so
// dropping duplicate copies changes nothing observable.
// Hex is gated on an all-hex scan: DecodeString
// allocates its output before validating.
func decodeEncodedToken(token string) [][]byte {
	var out [][]byte
	hasStd, hasURL, hasPad, allHex := false, false, false, true
	for i := 0; i < len(token); i++ {
		switch c := token[i]; {
		case c == '+' || c == '/':
			hasStd, allHex = true, false
		case c == '-' || c == '_':
			hasURL, allHex = true, false
		case c == '=':
			hasPad, allHex = true, false
		case ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F'):
		default:
			allHex = false
		}
	}
	if allHex && len(token)%2 == 0 {
		if raw, err := hex.DecodeString(token); err == nil {
			out = append(out, raw)
		}
	}
	if hasStd && hasURL {
		return out
	}
	var enc *base64.Encoding
	switch {
	case hasURL && (hasPad || len(token)%4 == 0):
		enc = base64.URLEncoding
	case hasURL:
		enc = base64.RawURLEncoding
	case hasPad || len(token)%4 == 0:
		enc = base64.StdEncoding
	default:
		enc = base64.RawStdEncoding
	}
	if raw, err := enc.DecodeString(token); err == nil {
		// Hex and base64 can only agree on the empty
		// token, but keep the distinct-set promise
		// exact rather than argued.
		dup := false
		for _, prev := range out {
			if bytes.Equal(prev, raw) {
				dup = true
			}
		}
		if !dup {
			out = append(out, raw)
		}
	}
	// Base32 wrapped tokens (lane H): a field served
	// base32-encoded still served the value, and a
	// control echoing it base32 must downgrade the raw
	// proof — proof and control decode the same set.
	// Lower-case renderings decode via the upper-case
	// form; the alphabets reject what they cannot read,
	// and a garbage decoding simply holds no marker.
	upper := strings.ToUpper(token)
	for _, b32 := range []*base32.Encoding{
		base32.StdEncoding, base32.HexEncoding,
		base32.StdEncoding.WithPadding(base32.NoPadding),
		base32.HexEncoding.WithPadding(base32.NoPadding),
	} {
		raw, err := b32.DecodeString(upper)
		if err != nil || len(raw) == 0 {
			continue
		}
		dup := false
		for _, prev := range out {
			if bytes.Equal(prev, raw) {
				dup = true
			}
		}
		if !dup {
			out = append(out, raw)
		}
	}
	return out
}

// decodedVariants returns s plus its decoded spellings,
// each only when the relevant encoding is present and s
// is within the decode bound. Composed rounds catch
// mixed-layer spellings (percent-encoded HTML entity,
// entity-encoded percent) so leak and control checks
// agree; review 2026-12-28 second pass: two rounds
// stopped one layer short of a triple-mixed spelling
// (percent of entity of percent), so a control carrying
// it did not downgrade. Rounds are bounded and the
// variant cap is enforced inside the loop, not just at
// round boundaries.
func decodedVariants(s string) []string {
	out := []string{s}
	if len(s) > maxDecodeBytes {
		return out
	}
	seen := map[string]bool{s: true}
	frontier := []string{s}
	for round := 0; round < 4 && len(out) < 24; round++ {
		var next []string
		for _, v := range frontier {
			for _, dec := range spellingTransforms(v) {
				if dec != v && !seen[dec] && len(out) < 24 {
					seen[dec] = true
					out = append(out, dec)
					next = append(next, dec)
				}
			}
		}
		frontier = next
	}
	return out
}

// spellingTransforms applies each single decoding whose
// trigger characters are present.
func spellingTransforms(s string) []string {
	var out []string
	if strings.Contains(s, "%") {
		dec := percentDecode(s)
		out = append(out, dec)
		if strings.Contains(dec, "+") {
			out = append(out, strings.ReplaceAll(dec, "+", " "))
		}
	} else if strings.Contains(s, "+") {
		out = append(out, strings.ReplaceAll(s, "+", " "))
	}
	if strings.Contains(s, `\`) {
		out = append(out, repeatDecode(s, literalUnescape))
		// CSS escapes (\62<space> is 'b') are how a style
		// block carries the same text (lane C).
		out = append(out, cssUnescape(s))
		if joined, ok := jsonStrings(s); ok {
			out = append(out, joined)
		}
	}
	if strings.Contains(s, "&") && strings.Contains(s, ";") {
		out = append(out, repeatDecode(s, html.UnescapeString))
	}
	if strings.Contains(s, "=") {
		// Quoted-printable error pages / mail-shaped
		// bodies (wave 14C).
		out = append(out, quotedPrintableDecode(s))
	}
	if folded := foldSpellingVariant(s); folded != s {
		out = append(out, folded)
	}
	if strings.Contains(s, "\x00") {
		// UTF-16LE/BE rendering (charset=utf-16 bodies,
		// lane H): ASCII rides with a NUL beside every
		// byte, so the NUL-stripped view is the text a
		// UTF-16 reader sees. canary.MaskMarkers already
		// treats a NUL-split marker as the marker; the
		// judge must see the same spelling in proof and
		// in controls, or it calls a UTF-16 leak
		// enforced and lets a UTF-16 echo confirm raw.
		out = append(out, strings.ReplaceAll(s, "\x00", ""))
	}
	return out
}

// repeatDecode applies a decoding until it stabilises,
// bounded: double/triple spellings (\\u0040, &amp;#64;,
// %25252d via percentDecode's own loop) collapse to the
// value a decoding reader sees (wave 14C).
func repeatDecode(s string, decode func(string) string) string {
	for round := 0; round < 4; round++ {
		dec := decode(s)
		if dec == s {
			return s
		}
		s = dec
	}
	return s
}

// percentDecode decodes %XX sequences, leaving invalid
// sequences untouched (a body with a stray % still gets
// its valid encodings decoded). Repeatedly-encoded
// spellings (%25252d) collapse too, bounded (wave 14C).
func percentDecode(s string) string {
	return repeatDecode(s, percentDecodeOnce)
}

func percentDecodeOnce(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// literalUnescape decodes \uXXXX, \UXXXXXXXX, \u{...},
// \xXX, octal (\055) and simple (\/, \\, \n, ...)
// escape sequences in plain text, including JS-style
// surrogate pairs and \x byte runs that spell UTF-8
// (caf\xc3\xa9 is café). Wave 14C: a JSONP/plain-text
// body spelling a slash or hyphen this way is the same
// value in a control as in the replay body.
// cssUnescape resolves CSS escapes: \HHHHHH (1-6 hex
// digits, one optional whitespace terminator) is that code
// point, \<char> is the char itself.
func cssUnescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		j := i + 1
		for j < len(s) && j <= i+6 &&
			(s[j] >= '0' && s[j] <= '9' || s[j] >= 'a' && s[j] <= 'f' ||
				s[j] >= 'A' && s[j] <= 'F') {
			j++
		}
		if j > i+1 {
			if v, err := strconv.ParseUint(s[i+1:j], 16, 32); err == nil &&
				v > 0 && v <= 0x10ffff && !(v >= 0xd800 && v <= 0xdfff) {
				b.WriteRune(rune(v))
				if j < len(s) && (s[j] == ' ' || s[j] == '\t') {
					j++
				}
				i = j - 1
				continue
			}
		}
		if s[i+1] == '\n' || s[i+1] == '\r' {
			i++
			continue
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String()
}

func literalUnescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == 'x' {
				// Collect a run of \xXX bytes.
				var raw []byte
				j := i
				for j+4 <= len(s) && s[j] == '\\' && s[j+1] == 'x' {
					n, err := strconv.ParseUint(s[j+2:j+4], 16, 8)
					if err != nil {
						break
					}
					raw = append(raw, byte(n))
					j += 4
				}
				if len(raw) > 0 {
					if utf8.Valid(raw) {
						b.Write(raw)
					} else {
						for _, c := range raw {
							b.WriteRune(rune(c))
						}
					}
					i = j
					continue
				}
			}
			if s[i+1] == 'u' && i+2 < len(s) && s[i+2] == '{' {
				if close := strings.IndexByte(s[i+3:], '}'); close > 0 && close <= 6 {
					if n, err := strconv.ParseUint(s[i+3:i+3+close], 16, 32); err == nil &&
						n <= 0x10FFFF && !(0xD800 <= n && n <= 0xDFFF) {
						b.WriteRune(rune(n))
						i += 3 + close + 1
						continue
					}
				}
			}
			if simple, ok := simpleEscapes[s[i+1]]; ok {
				b.WriteByte(simple)
				i += 2
				continue
			}
			if '0' <= s[i+1] && s[i+1] <= '7' {
				// Octal escape: up to 3 digits, value
				// capped at 0o377 like JS string escapes.
				j, n := i+1, 0
				for j < len(s) && j < i+4 && '0' <= s[j] && s[j] <= '7' {
					n = n*8 + int(s[j]-'0')
					j++
				}
				if n <= 0o377 {
					b.WriteByte(byte(n))
					i = j
					continue
				}
			}
			var digits int
			switch s[i+1] {
			case 'u':
				digits = 4
			case 'U':
				digits = 8
			}
			if digits > 0 && i+2+digits <= len(s) {
				if n, err := strconv.ParseUint(s[i+2:i+2+digits], 16, 32); err == nil && n <= 0x10FFFF {
					if 0xD800 <= n && n <= 0xDBFF && i+2+digits+6 <= len(s) &&
						s[i+2+digits] == '\\' && s[i+3+digits] == 'u' {
						lo, err := strconv.ParseUint(s[i+4+digits:i+8+digits], 16, 32)
						if err == nil && 0xDC00 <= lo && lo <= 0xDFFF {
							b.WriteRune(rune(0x10000 + (n-0xD800)<<10 + (lo - 0xDC00)))
							i += 2 + digits + 6
							continue
						}
					}
					if !(0xD800 <= n && n <= 0xDFFF) {
						b.WriteRune(rune(n))
						i += 2 + digits
						continue
					}
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

var simpleEscapes = map[byte]byte{
	'/': '/', '\\': '\\', '"': '"', '\'': '\'',
	'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r',
	't': '\t', 'v': '\v',
}

// jsonStrings returns every JSON string value and object
// key in s, joined with NUL separators so a needle cannot
// span two strings. ok is false when s is not exactly one
// JSON document (trailing data included).
func jsonStrings(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '"') {
		return "", false
	}
	v, ok := decodeSingleJSON(s)
	if !ok {
		return "", false
	}
	var parts []string
	nodes := 0
	var walk func(any)
	walk = func(x any) {
		nodes++
		if nodes > 100000 {
			return
		}
		switch t := x.(type) {
		case string:
			parts = append(parts, t)
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				parts = append(parts, k)
				walk(t[k])
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return strings.Join(parts, "\x00"), true
}

// decodeSingleJSON decodes exactly one JSON document;
// trailing non-whitespace data is rejected, so a body
// like {"email":…} {"email":…} is not silently read as
// its first document.
func decodeSingleJSON(s string) (any, bool) {
	if jsonAmbiguousBody(s) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(stripJSONBOM(s)))
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

func sortedPrivate(in []PrivateValue) []PrivateValue {
	out := append([]PrivateValue(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// MarkerFieldPath returns the JSON path (e.g.
// $.notes[0].body) of the first string value containing
// marker, or "" when the body is not JSON or the marker
// is not inside a string value. Evidence packs cite the
// exact field that leaked.
func MarkerFieldPath(body, marker string) string {
	v, ok := decodeSingleJSON(body)
	if !ok {
		return ""
	}
	return findPath(v, marker, "$")
}

// pathSegment renders one JSON object key for a field
// path. Only a plain field name is cited verbatim: a key
// can itself be private data (an email-keyed map, the
// canary marker as a key, a long hex id), and the path
// travels into reasons and evidence packs, so anything
// else is redacted to [*] (review 2026-12-30).
func pathSegment(path, key string) string {
	if safeFieldName(key) {
		return path + "." + key
	}
	return path + "[*]"
}

func safeFieldName(key string) bool {
	if key == "" || len(key) > 40 || len(canary.FindMarkers(key)) > 0 {
		return false
	}
	hexOnly := len(key) >= 32
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !isAlnumByte(c) && c != '_' && c != '-' {
			return false
		}
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F')) {
			hexOnly = false
		}
	}
	return !hexOnly
}

func findPath(v any, marker, path string) string {
	switch t := v.(type) {
	case string:
		if strings.Contains(t, marker) || containsValue(t, marker) {
			return path
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if p := findPath(t[k], marker, pathSegment(path, k)); p != "" {
				return p
			}
		}
	case []any:
		for i, e := range t {
			if p := findPath(e, marker, fmt.Sprintf("%s[%d]", path, i)); p != "" {
				return p
			}
		}
	}
	return ""
}

// jsonIDFieldEquals reports whether body is a JSON
// object (possibly inside a known envelope) whose
// id-like field equals id. A bare substring match proves
// nothing (the id is usually in the URL and may be
// echoed); a structured id field means the server
// serialised the object itself.
func jsonIDFieldEquals(body, id string) bool {
	v, ok := decodeJSONObject(body)
	if !ok {
		return false
	}
	if idFieldEquals(v, id) || objectID(body) == id {
		return true
	}
	for _, w := range softDeleteWrappers {
		if inner, ok := v[w].(map[string]any); ok && idFieldEquals(inner, id) {
			return true
		}
	}
	return false
}

func idFieldEquals(v map[string]any, id string) bool {
	for _, k := range []string{"id", "_id", "uuid", "object_id", "objectId"} {
		if s, ok := v[k].(string); ok && s == id {
			return true
		}
		if n, ok := v[k].(json.Number); ok && numberString(n) == id {
			return true
		}
	}
	return false
}

// formatJSONNumber renders an integral JSON number
// exactly (123456789, not 1.23456789e+08) so numeric ids
// compare equal to their decimal spelling.
func formatJSONNumber(f float64) string {
	if f == math.Trunc(f) && math.Abs(f) <= 9e15 {
		return strconv.FormatInt(int64(f), 10)
	}
	return fmt.Sprintf("%v", f)
}

// ClassifyCache separates a shared-cache leak from a
// missing ownership check (Kimi review 2026-12-14): if
// the plain replay confirmed but a cache-busted,
// fresh-session replay did not, the marker most likely
// came from a cache keyed without auth — a real flaw,
// but a different one with different remediation, so it
// is classified cache_leak and never reportable as BOLA.
// Both confirming keeps the original verdict.
func ClassifyCache(plain, fresh Decision) Decision {
	if plain.Verdict != Confirmed {
		plain.Reportable = false
		return plain
	}
	// The fresh run excludes the cache only by confirming
	// the SAME finding, bound the same way ConfirmTwice
	// binds: distinct identities matching the plain run,
	// same class/rule/field/field-path, a rule/class pair
	// that can confirm, and the same non-empty marker hash
	// (or bound field). An unbound or self-access
	// "confirmation" excludes nothing.
	sameFinding := fresh.Verdict == Confirmed &&
		distinctIdentities(fresh.OwnerLabel, fresh.AccessedAs) &&
		!labelHasControls(plain.OwnerLabel) &&
		!labelHasControls(plain.AccessedAs) &&
		!labelHasControls(fresh.OwnerLabel) &&
		!labelHasControls(fresh.AccessedAs) &&
		strings.TrimSpace(plain.OwnerLabel) == strings.TrimSpace(fresh.OwnerLabel) &&
		strings.TrimSpace(plain.AccessedAs) == strings.TrimSpace(fresh.AccessedAs) &&
		plain.Class != "" && plain.Class == fresh.Class &&
		plain.Rule != "" && plain.Rule == fresh.Rule &&
		plain.Field == fresh.Field &&
		plain.FieldPath == fresh.FieldPath &&
		validConfirmedRuleClass(plain) && validConfirmedRuleClass(fresh) &&
		markerBound(plain, fresh)
	if !sameFinding {
		out := plain
		out.Verdict, out.Rule, out.Class = Inconclusive, RuleCacheLeak, ClassCacheLeak
		out.Reportable = false
		out.Reason = "marker present on plain replay but the cache-busted fresh-session replay did not confirm the same finding: shared-cache leak, not proven missing ownership check"
		return out
	}
	return plain
}

// ValuePresent reports whether proof occurs in body as a
// whole value, not glued inside a longer one (review
// 2026-12-27: bfla substring matching confirmed "Alice
// Smith" inside "Alice Smithson").
func ValuePresent(body, proof string) bool {
	if proof == "" {
		return false
	}
	return containsValue(body, proof)
}
