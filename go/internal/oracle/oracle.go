// Package oracle is the deterministic judge: the only
// code allowed to declare that one identity received
// another's private data. No LLM, no similarity score.
//
// Verdict rules, in proof-strength order:
//  1. CONFIRMED — the replayed response (identity B)
//     contains a canary marker registered to identity A,
//     or an owner-only private value (distinctive value
//     seen in A's traffic, never in B's own baseline).
//  2. NOT_CONFIRMED — access was refused (401/403/404)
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
	Reportable    bool   // true only after second clean run (ConfirmTwice)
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
			d.Verdict, d.Rule = Confirmed, RuleCanaryMarker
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
		if inBaseline(pv.Value, in.BaselineBodies) {
			d.Verdict, d.Rule = Inconclusive, RuleSharedBaseline
			d.Field = pv.Field
			d.Reason = fmt.Sprintf("private value of field %q also appears in %s baseline traffic", pv.Field, in.AccessedAs)
			return d
		}
		d.Verdict, d.Rule = Confirmed, RulePrivateValue
		d.Field = pv.Field
		d.Reason = fmt.Sprintf("%s received %s's private value for field %q",
			in.AccessedAs, in.OwnerLabel, pv.Field)
		return d
	}

	switch {
	case status == 401 || status == 403 || status == 404:
		d.Verdict, d.Rule = NotConfirmed, RuleRefused
		d.Reason = fmt.Sprintf("access refused with status %d and no private data in body", status)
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

// ConfirmTwice combines two independent runs of the same
// replay. Reportable requires BOTH runs CONFIRMED; a
// single confirmation stays a candidate, and any
// disagreement is inconclusive (flaky enforcement or
// dynamic content — investigate, don't report).
func ConfirmTwice(first, second Decision) Decision {
	out := first
	switch {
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
	return models.Finding{
		Title:         fmt.Sprintf("BOLA: %s accessed %s's private object", d.AccessedAs, d.OwnerLabel),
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
