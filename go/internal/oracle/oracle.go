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
	"sort"
	"strings"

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

// Judge classifies one replay deterministically.
func Judge(in Input) Decision {
	d := Decision{OwnerLabel: in.OwnerLabel, AccessedAs: in.AccessedAs}
	res := in.Replay
	body := res.Exchange.ResponseBody
	status := res.Exchange.Status

	if res.TransportErr != "" {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = "no response received: " + res.TransportErr
		return d
	}

	// Canary evidence first: strongest proof, checked
	// even on non-2xx (a 403 that leaks the marker in an
	// error body still leaked private content).
	if in.Registry != nil {
		for _, marker := range canary.FindMarkers(body) {
			owner, ok := in.Registry.OwnerOf(marker)
			if !ok || owner != in.OwnerLabel || owner == in.AccessedAs {
				continue
			}
			if strings.Contains(res.Exchange.URL, marker) ||
				strings.Contains(res.Exchange.RequestBody, marker) ||
				strings.Contains(in.NegativeControlBody, marker) {
				d.Verdict, d.Rule = Inconclusive, RuleReflectedInput
				d.MarkerHash = canary.Hash(marker)
				d.Reason = "canary marker is reflected from request input (negative control echoed it); match proves nothing"
				return d
			}
			if strings.Contains(in.UnauthenticatedBody, marker) {
				d.Verdict, d.Rule = Inconclusive, RulePublicAccess
				d.MarkerHash = canary.Hash(marker)
				d.Reason = "canary marker visible without any credentials: public access / broken auth, not BOLA"
				return d
			}
			if inBaseline(marker, in.BaselineBodies) {
				d.Verdict, d.Rule = Inconclusive, RuleSharedBaseline
				d.MarkerHash = canary.Hash(marker)
				d.Reason = fmt.Sprintf("owner canary also appears in %s baseline traffic (shared object?)", in.AccessedAs)
				return d
			}
			d.Verdict, d.Rule, d.Class = Confirmed, RuleCanaryMarker, ClassObjectRead
			d.MarkerHash = canary.Hash(marker)
			d.FieldPath = MarkerFieldPath(body, marker)
			d.Reason = fmt.Sprintf("%s received a response containing %s's canary marker (sha256 %s)",
				in.AccessedAs, in.OwnerLabel, d.MarkerHash)
			if d.FieldPath != "" {
				d.Reason += " at " + d.FieldPath
			}
			return d
		}
	}

	// Owner-only private values next.
	for _, pv := range sortedPrivate(in.PrivateValues) {
		if len(pv.Value) < MinPrivateValueLen || !strings.Contains(body, pv.Value) {
			continue
		}
		// Same controls as the canary branch: a private
		// value echoed by the negative control is
		// reflection, and one visible unauthenticated is
		// public access — neither proves BOLA. (Gap found
		// by hardening tests 2026-12-15: this branch
		// previously checked only the baseline.)
		if strings.Contains(res.Exchange.URL, pv.Value) ||
			strings.Contains(res.Exchange.RequestBody, pv.Value) ||
			strings.Contains(in.NegativeControlBody, pv.Value) {
			d.Verdict, d.Rule = Inconclusive, RuleReflectedInput
			d.Field = pv.Field
			d.Reason = fmt.Sprintf("private value of field %q is reflected from request input (negative control echoed it); match proves nothing", pv.Field)
			return d
		}
		if strings.Contains(in.UnauthenticatedBody, pv.Value) {
			d.Verdict, d.Rule = Inconclusive, RulePublicAccess
			d.Field = pv.Field
			d.Reason = fmt.Sprintf("private value of field %q visible without any credentials: public access / broken auth, not BOLA", pv.Field)
			return d
		}
		if inBaseline(pv.Value, in.BaselineBodies) {
			d.Verdict, d.Rule = Inconclusive, RuleSharedBaseline
			d.Field = pv.Field
			d.Reason = fmt.Sprintf("private value of field %q also appears in %s baseline traffic", pv.Field, in.AccessedAs)
			return d
		}
		d.Verdict, d.Rule, d.Class = Confirmed, RulePrivateValue, ClassObjectRead
		d.Field = pv.Field
		// Bind the proof by hash so evidence packs can be
		// built for private-value findings (live crAPI
		// 2026-12-16); raw value never stored.
		d.MarkerHash = canary.Hash(pv.Value)
		d.Reason = fmt.Sprintf("%s received %s's private value for field %q",
			in.AccessedAs, in.OwnerLabel, pv.Field)
		return d
	}

	if status >= 200 && status < 300 && len(in.ObjectID) >= 4 &&
		jsonIDFieldEquals(body, in.ObjectID) && !inBaseline(in.ObjectID, in.BaselineBodies) {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleObjectNoMarker, ClassFieldStripped
		d.Reason = fmt.Sprintf("%s received %s's object %q with private fields stripped (field-level enforcement); object-level access unproven as a data leak", in.AccessedAs, in.OwnerLabel, in.ObjectID)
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
	case first.Verdict == Confirmed && second.Verdict == Confirmed &&
		(first.OwnerLabel != second.OwnerLabel ||
			first.AccessedAs != second.AccessedAs ||
			(first.Class != "" && second.Class != "" && first.Class != second.Class) ||
			(first.MarkerHash != "" && second.MarkerHash != "" && first.MarkerHash != second.MarkerHash)):
		// Two different findings do not reproduce each
		// other: a delete + an alter, or different
		// identities/markers, is not a second clean run.
		out.Verdict = Inconclusive
		out.Rule = RuleUnproven2xx
		out.Reportable = false
		out.Reproductions = 1
		out.Reason = "confirmed twice but not the same finding (owner/accessed-as/class/marker differ); not reportable"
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

// Finding projects a reportable decision into the core
// Finding model. It returns ok=false for anything not
// reportable — nothing becomes a Finding any other way.
func (d Decision) Finding(endpoint string) (models.Finding, bool) {
	if !d.Reportable || d.Verdict != Confirmed {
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
		if strings.Contains(b, needle) {
			return true
		}
	}
	return false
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
	var v any
	dec := json.NewDecoder(strings.NewReader(body))
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	return findPath(v, marker, "$")
}

func findPath(v any, marker, path string) string {
	switch t := v.(type) {
	case string:
		if strings.Contains(t, marker) {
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
// object whose id-like field equals id. A bare substring
// match proves nothing (the id is usually in the URL and
// may be echoed); a structured id field means the server
// serialised the object itself.
func jsonIDFieldEquals(body, id string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	for _, k := range []string{"id", "_id", "uuid", "object_id", "objectId"} {
		if s, ok := v[k].(string); ok && s == id {
			return true
		}
		if f, ok := v[k].(float64); ok && fmt.Sprintf("%v", f) == id {
			return true
		}
	}
	return false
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
	if plain.Verdict == Confirmed && fresh.Verdict != Confirmed {
		out := plain
		out.Verdict, out.Rule, out.Class = Inconclusive, RuleCacheLeak, ClassCacheLeak
		out.Reportable = false
		out.Reason = "marker present on plain replay but absent on cache-busted fresh-session replay: shared-cache leak, not proven missing ownership check"
		return out
	}
	return plain
}
