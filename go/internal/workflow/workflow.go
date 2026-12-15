// Package workflow is the workflow-context (state-transition)
// inventory over recorded traffic: Week 2 day 1 (2026-12-09),
// from that day's research note
// (hidden_files/research/research-2026-12-09.md).
//
// The BOLA taxonomy built from 84 confirmed bug-bounty reports
// (APIsec Research Labs, 2026) names Workflow-Context as one of
// the smaller families, and state-changing operations overall
// are 46.4% of confirmed cases. The verb-based actionlevel
// inventory catches PUT/PATCH/DELETE on an object, but the
// commonest state-changing shape in real APIs is an action
// route — POST /orders/{id}/cancel, POST /invoices/{id}/refund
// — which looks like a harmless POST create to a verb scan.
//
// This module inventories those routes: a state-changing
// method (POST/PUT/PATCH/DELETE) whose path carries a known
// transition word as a segment (or hyphen/underscore part of
// one). Per template it records the transitions seen, the
// identities served and refused, the distinct object IDs, and
// whether the same object was transitioned by more than one
// identity.
//
// Verdicts per template:
//   - transition_cross_identity_served: the same object ID was
//     served a transition to at least two identities — the
//     workflow-context shape worth a Week 3 probe first.
//   - transition_served: transitions served, but no object
//     crossed identities in the recordings.
//   - transition_refused_only: every recorded transition was
//     refused (401/403/404).
//
// A flag is a signal, not a finding — the standing rule of
// every inventory module. A shared workspace legitimately lets
// two members cancel the same order; recordings cannot tell a
// grant from a missing check. Ownership and the Week 4 oracle
// decide. Object ID values are counted, never listed.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package workflow

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossServed = "transition_cross_identity_served"
	VerdictServed      = "transition_served"
	VerdictRefusedOnly = "transition_refused_only"
	// VerdictInconclusive: nothing served and not every
	// transition refused (e.g. 500s) — never label an
	// erroring endpoint as safely refusing.
	VerdictInconclusive = "transition_inconclusive"
)

// Transitions is the known state-transition vocabulary matched
// against path segments.
var Transitions = map[string]bool{
	"accept": true, "activate": true, "approve": true,
	"archive": true, "assign": true, "ban": true,
	"cancel": true, "checkout": true, "close": true,
	"complete": true, "confirm": true, "deactivate": true,
	"decline": true, "deliver": true, "demote": true,
	"disable": true, "enable": true, "expire": true,
	"lock": true, "pay": true, "promote": true,
	"publish": true, "refund": true, "reject": true,
	"release": true, "renew": true, "reopen": true,
	"restore": true, "revoke": true, "ship": true,
	"submit": true, "suspend": true, "transfer": true,
	"unarchive": true, "unassign": true, "unban": true,
	"unlock": true, "unpublish": true, "unsuspend": true,
	"verify": true, "withdraw": true,
}

var stateChanging = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

func isIDSegment(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || opaqueIDSegment(seg)
}

// opaqueIDSegment reports whether a segment looks like an
// opaque identifier (at least 8 chars, letters and digits
// mixed, no separators) rather than a route word — crAPI
// community post IDs have this shape, and printing one would
// leak the very value these inventories never list.
func opaqueIDSegment(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

// parsePath returns the template, the transition word ("" when
// none) and the last ID segment value ("" when none).
func parsePath(rawURL string) (template, transition, objectID string) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/", "", ""
	}
	parts := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if models.IsTokenPathSegment(seg) {
			parts = append(parts, "{redacted}")
			if isIDSegment(seg) {
				objectID = seg
			}
			continue
		}
		if isIDSegment(seg) {
			parts = append(parts, "{id}")
			objectID = seg
			continue
		}
		parts = append(parts, seg)
		for _, part := range strings.FieldsFunc(strings.ToLower(seg), func(r rune) bool {
			return r == '-' || r == '_'
		}) {
			if Transitions[part] && transition == "" {
				transition = part
			}
		}
	}
	return "/" + strings.Join(parts, "/"), transition, objectID
}

// Entry is one transition-template record.
type Entry struct {
	Template        string
	Transitions     []string
	Hits            int
	Served          int
	Refused         int
	ServedBy        []string // identities served at least once
	DistinctObjects int
	CrossObjects    int // objects served to >= 2 identities
	Verdict         string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	return fmt.Sprintf("%s (%s): %d hit(s), %d served to %s, %d refused, %d distinct object(s), %d crossed identities — a shared workspace looks identical, so ownership decides",
		e.Template, strings.Join(e.Transitions, ","), e.Hits, e.Served,
		strings.Join(e.ServedBy, ","), e.Refused, e.DistinctObjects, e.CrossObjects)
}

// Analyze inventories state-transition routes in the recordings.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry       Entry
		transitions map[string]bool
		servedBy    map[string]bool
		objects     map[string]map[string]bool // object -> identities served
	}
	byTemplate := map[string]*agg{}
	for _, ex := range exchanges {
		if !stateChanging[strings.ToUpper(ex.Method)] {
			continue
		}
		template, transition, objectID := parsePath(ex.URL)
		if transition == "" {
			continue
		}
		a, ok := byTemplate[template]
		if !ok {
			a = &agg{
				entry:       Entry{Template: template},
				transitions: map[string]bool{},
				servedBy:    map[string]bool{},
				objects:     map[string]map[string]bool{},
			}
			byTemplate[template] = a
		}
		a.entry.Hits++
		a.transitions[transition] = true
		served := ex.Status >= 200 && ex.Status < 300
		if served {
			a.entry.Served++
			a.servedBy[ex.IdentityLabel] = true
		}
		if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
			a.entry.Refused++
		}
		if objectID != "" {
			if a.objects[objectID] == nil {
				a.objects[objectID] = map[string]bool{}
			}
			if served {
				a.objects[objectID][ex.IdentityLabel] = true
			}
		}
	}

	out := []Entry{}
	for _, a := range byTemplate {
		entry := a.entry
		for t := range a.transitions {
			entry.Transitions = append(entry.Transitions, t)
		}
		sort.Strings(entry.Transitions)
		for id := range a.servedBy {
			entry.ServedBy = append(entry.ServedBy, id)
		}
		sort.Strings(entry.ServedBy)
		entry.DistinctObjects = len(a.objects)
		for _, identities := range a.objects {
			if len(identities) >= 2 {
				entry.CrossObjects++
			}
		}
		switch {
		case entry.CrossObjects > 0:
			entry.Verdict = VerdictCrossServed
		case entry.Served > 0:
			entry.Verdict = VerdictServed
		case entry.Refused > 0 && entry.Refused == entry.Hits:
			entry.Verdict = VerdictRefusedOnly
		default:
			entry.Verdict = VerdictInconclusive
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictCrossServed: 0, VerdictServed: 1, VerdictInconclusive: 2, VerdictRefusedOnly: 3}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		return out[i].Template < out[j].Template
	})
	return out
}
