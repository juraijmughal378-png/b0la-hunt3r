// Package oracle is the deterministic judge: the only
// code allowed to declare that one identity received
// another's private data. No LLM, no similarity score.
//
// Verdict rules, in proof-strength order:
//  1. CONFIRMED — the replayed response (identity B)
//     contains a canary marker registered to identity A,
//     or an owner-only private value (distinctive value
//     seen in A's traffic, never in B's own baseline).
//  2. NOT_CONFIRMED — access was refused (401/403/404,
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
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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
	owner, accessed = strings.TrimSpace(owner), strings.TrimSpace(accessed)
	return owner != "" && accessed != "" && !strings.EqualFold(owner, accessed)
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
	if res.TransportErr != "" {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = "no response received: " + res.TransportErr
		return d
	}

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
			if !ok || !strings.EqualFold(strings.TrimSpace(owner), ownerLabel) ||
				strings.EqualFold(strings.TrimSpace(owner), accessedAs) {
				continue
			}
			dd := d
			switch {
			case containsValue(res.Exchange.URL, marker) ||
				containsValue(res.Exchange.RequestBody, marker) ||
				containsValue(in.NegativeControlBody, marker):
				dd.Verdict, dd.Rule = Inconclusive, RuleReflectedInput
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "canary marker is reflected from request input (negative control echoed it); match proves nothing"
				noteDowngrade(dd)
				continue
			case containsValue(in.UnauthenticatedBody, marker):
				dd.Verdict, dd.Rule = Inconclusive, RulePublicAccess
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = "canary marker visible without any credentials: public access / broken auth, not BOLA"
				noteDowngrade(dd)
				continue
			case inBaseline(marker, in.BaselineBodies):
				dd.Verdict, dd.Rule = Inconclusive, RuleSharedBaseline
				dd.MarkerHash = canary.Hash(marker)
				dd.Reason = fmt.Sprintf("owner canary also appears in %s baseline traffic (shared object?)", accessedAs)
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
		if len(pv.Value) < MinPrivateValueLen || !containsValue(body, pv.Value) {
			continue
		}
		// Same controls as the canary branch: a private
		// value echoed by the negative control is
		// reflection, and one visible unauthenticated is
		// public access — neither proves BOLA. (Gap found
		// by hardening tests 2026-12-15: this branch
		// previously checked only the baseline.)
		dd := d
		switch {
		case containsValue(res.Exchange.URL, pv.Value) ||
			containsValue(res.Exchange.RequestBody, pv.Value) ||
			containsValue(in.NegativeControlBody, pv.Value):
			dd.Verdict, dd.Rule = Inconclusive, RuleReflectedInput
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("private value of field %q is reflected from request input (negative control echoed it); match proves nothing", pv.Field)
			noteDowngrade(dd)
			continue
		case containsValue(in.UnauthenticatedBody, pv.Value):
			dd.Verdict, dd.Rule = Inconclusive, RulePublicAccess
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("private value of field %q visible without any credentials: public access / broken auth, not BOLA", pv.Field)
			noteDowngrade(dd)
			continue
		case inBaseline(pv.Value, in.BaselineBodies):
			dd.Verdict, dd.Rule = Inconclusive, RuleSharedBaseline
			dd.Field = pv.Field
			dd.Reason = fmt.Sprintf("private value of field %q also appears in %s baseline traffic", pv.Field, accessedAs)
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

	if status >= 200 && status < 300 && len(in.ObjectID) >= 4 &&
		jsonIDFieldEquals(body, in.ObjectID) && !inBaseline(in.ObjectID, in.BaselineBodies) {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleObjectNoMarker, ClassFieldStripped
		d.Reason = fmt.Sprintf("%s received %s's object %q with private fields stripped (field-level enforcement); object-level access unproven as a data leak", accessedAs, ownerLabel, in.ObjectID)
		return d
	}

	switch {
	case status == 401 || status == 403 || status == 404:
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
	case status >= 200 && status < 300 && strings.TrimSpace(body) == "":
		d.Verdict, d.Rule = Inconclusive, RuleEmptyResponse
		d.Reason = "empty 2xx response: silent enforcement and empty object look identical"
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
		(first.OwnerLabel != second.OwnerLabel ||
			first.AccessedAs != second.AccessedAs ||
			first.Class == "" || second.Class == "" || first.Class != second.Class ||
			first.Rule == "" || second.Rule == "" || first.Rule != second.Rule ||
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
		out.Reason = "confirmed twice but not the same finding (owner/accessed-as/class/rule/marker differ or unbound); not reportable"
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
		if first.Verdict == NotConfirmed && second.Verdict == NotConfirmed {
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
func markerBound(first, second Decision) bool {
	if first.MarkerHash != "" || second.MarkerHash != "" {
		return first.MarkerHash != "" && first.MarkerHash == second.MarkerHash
	}
	return first.Field != "" && first.Field == second.Field
}

// reportableFinding is the shared Finding gate: the
// Reportable flag alone never mints a finding. The
// decision must be CONFIRMED, reproduced at least twice,
// name two distinct identities, and carry one of the
// classes the projection is for (a cache leak or a
// field-stripped read is never a BOLA finding).
func reportableFinding(d Decision, classes ...Class) bool {
	if !d.Reportable || d.Verdict != Confirmed || d.Reproductions < 2 ||
		!distinctIdentities(d.OwnerLabel, d.AccessedAs) {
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
	if !reportableFinding(d, ClassObjectRead, ClassFunctionLevel) {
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

func inBaseline(needle string, bodies []string) bool {
	for _, b := range bodies {
		if containsValue(b, needle) {
			return true
		}
	}
	return false
}

// maxDecodeBytes bounds the decoded-variant matching
// below: a body larger than this is matched raw only, so
// a hostile or pathological body cannot make the oracle
// allocate unbounded decoded copies.
const maxDecodeBytes = 4 << 20

// containsValue reports whether needle occurs in haystack
// raw or in a decoded spelling of it: percent-encoded
// (alice%40lab.local), form-encoded (+ for space),
// JSON-escaped ("alice\u0040lab.local" inside a JSON
// string), or literal \uXXXX-escaped in plain text.
// Reflection and baseline controls must see the same
// spellings the leak check sees, or an encoded echo
// confirms and an encoded baseline fails to downgrade.
//
// An email-shaped needle must match as a whole mailbox:
// alice@lab.local inside malice@lab.local or
// alice@lab.local.evil.test is a different address, not
// the owner's value. Free-text occurrences ("contact
// alice@lab.local please") still match.
func containsValue(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	// A canary marker or an email mailbox spelled in a
	// different case is the same proof object (servers
	// normalise case); generic private values stay
	// case-sensitive. Controls use this same function, so
	// a case-variant baseline/reflection downgrades too.
	fold := canary.Valid(needle) || emailShape.MatchString(needle)
	for _, variant := range decodedVariants(haystack) {
		if fold {
			if valueOccurs(strings.ToLower(variant), strings.ToLower(needle)) {
				return true
			}
			continue
		}
		if valueOccurs(variant, needle) {
			return true
		}
	}
	return false
}

func valueOccurs(haystack, needle string) bool {
	if !emailShape.MatchString(needle) {
		return strings.Contains(haystack, needle)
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
		c := s[start-1]
		if isAlnumByte(c) || strings.IndexByte("._%+-", c) >= 0 {
			return false
		}
	}
	if end < len(s) {
		c := s[end]
		if isAlnumByte(c) || c == '-' {
			return false
		}
		if c == '.' && end+1 < len(s) && isAlnumByte(s[end+1]) {
			return false
		}
	}
	return true
}

func isAlnumByte(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// bodyMarkers returns every canary marker in body, raw or
// in a decoded spelling (see containsValue), sorted and
// deduplicated.
func bodyMarkers(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, variant := range decodedVariants(body) {
		found := canary.FindMarkers(variant)
		if lower := strings.ToLower(variant); lower != variant {
			// Case-normalised spelling of the same marker.
			found = append(found, canary.FindMarkers(lower)...)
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

// decodedVariants returns s plus its decoded spellings,
// each only when the relevant encoding is present and s
// is within the decode bound. A second round catches
// double spellings (percent-encoded HTML entity, entity-
// encoded percent) so leak and control checks agree.
func decodedVariants(s string) []string {
	out := []string{s}
	if len(s) > maxDecodeBytes {
		return out
	}
	seen := map[string]bool{s: true}
	frontier := []string{s}
	for round := 0; round < 2 && len(out) < 24; round++ {
		var next []string
		for _, v := range frontier {
			for _, dec := range spellingTransforms(v) {
				if dec != v && !seen[dec] {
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
		out = append(out, literalUnescape(s))
		if joined, ok := jsonStrings(s); ok {
			out = append(out, joined)
		}
	}
	if strings.Contains(s, "&") && strings.Contains(s, ";") {
		out = append(out, html.UnescapeString(s))
	}
	return out
}

// percentDecode decodes %XX sequences, leaving invalid
// sequences untouched (a body with a stray % still gets
// its valid encodings decoded).
func percentDecode(s string) string {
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

// literalUnescape decodes \uXXXX, \UXXXXXXXX and
// \xXX escape sequences in plain text, including
// JS-style surrogate pairs and \x byte runs that spell
// UTF-8 (caf\xc3\xa9 is café).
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
	dec := json.NewDecoder(strings.NewReader(s))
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
			if p := findPath(t[k], marker, path+"."+k); p != "" {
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
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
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
		if f, ok := v[k].(float64); ok && formatJSONNumber(f) == id {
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
	// the SAME finding: a fresh confirmation bound to a
	// different marker, identity, class or rule leaves the
	// plain marker's cache explanation standing. (Empty
	// fields bind nothing and do not conflict; ConfirmTwice
	// is the strict reportability gate.)
	conflicts := func(a, b string) bool { return a != "" && b != "" && a != b }
	sameFinding := fresh.Verdict == Confirmed &&
		!conflicts(plain.OwnerLabel, fresh.OwnerLabel) &&
		!conflicts(plain.AccessedAs, fresh.AccessedAs) &&
		!conflicts(string(plain.Class), string(fresh.Class)) &&
		!conflicts(plain.Rule, fresh.Rule) &&
		!conflicts(plain.MarkerHash, fresh.MarkerHash) &&
		!conflicts(plain.Field, fresh.Field)
	if !sameFinding {
		out := plain
		out.Verdict, out.Rule, out.Class = Inconclusive, RuleCacheLeak, ClassCacheLeak
		out.Reportable = false
		out.Reason = "marker present on plain replay but the cache-busted fresh-session replay did not confirm the same finding: shared-cache leak, not proven missing ownership check"
		return out
	}
	return plain
}
