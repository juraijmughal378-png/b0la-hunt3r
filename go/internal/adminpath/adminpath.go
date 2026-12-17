// Package adminpath is the privileged-route (BFLA) inventory
// over recorded traffic: the second extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-b.md
// §1).
//
// Broken Function Level Authorization (OWASP API5:2023) is
// the vertical sibling of BOLA: BOLA is about which object
// you can touch, BFLA about which function you can invoke.
// The admin button is hidden from regular users, but the
// endpoint behind it answers anyone with a valid session
// when the server never checks the role. Kaur (2026) found
// 11.9% of confirmed BOLA cases were vertical privilege
// failures. Privileged functions hide behind admin path
// prefixes (/admin/, /internal/, /manage/, /support/,
// /ops/) and behind method changes on shared paths.
//
// This module inventories every recorded route carrying a
// privileged segment — admin, internal, manage, management,
// support, ops, console, backoffice, superuser, root — with
// per-identity, per-method outcomes. The signal is a
// privileged route that serves successes and never refuses
// (401/403/404): whatever role check should guard it, the
// recordings show no evidence of one. A 400-class outcome
// is recorded separately as suspicious in the BFLA testing
// literature — the request passed authorisation and failed
// later — so validation failures are counted apart from
// refusals, never merged into them.
//
// Verdicts per privileged route:
//   - privileged_route_open: successes observed, no refusal
//     ever — undocumented role evidence: none.
//   - privileged_route_refused: at least one refusal
//     observed — some check exists on the route.
//   - privileged_route_inconclusive: neither success nor
//     refusal (only validation/other outcomes).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift rule. Recordings do not
// carry the caller's role: the identities that succeeded
// may all be administrators, and a route named "admin" may
// serve harmless data. Confirmation needs a low-privilege
// identity probing the route (Week 3 traffic, stopped by
// the user) and the Week 4 oracle verifying the effect.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, segments, identities, methods
// and counts.
package adminpath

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
	VerdictOpen         = "privileged_route_open"
	VerdictInconclusive = "privileged_route_inconclusive"
	VerdictRefused      = "privileged_route_refused"
)

// privilegedSegments are the path segments that mark a
// route as privileged-function territory.
var privilegedSegments = map[string]bool{
	"admin":      true,
	"internal":   true,
	"manage":     true,
	"management": true,
	"support":    true,
	"ops":        true,
	"console":    true,
	"backoffice": true,
	"superuser":  true,
	"root":       true,
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// isValidationFailure counts the outcomes the BFLA testing
// literature calls suspicious: the request passed
// authorisation and failed later (400/409/422).
func isValidationFailure(status int) bool {
	return status == 400 || status == 409 || status == 422
}

// routeOf derives the template (ID-shaped segments
// collapsed) and the privileged segment it carries, if any.
// Spellings that reach the same handler aggregate together:
// backslash separators, dot segments and ;matrix parameters
// (whose values are session-id shaped and never recorded)
// are normalised away before judging, and a segment carrying
// control characters folds to {redacted} so it cannot forge
// report lines.
func routeOf(rawURL string) (template, segment string) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// A backslash authority (http://lab\admin\users)
		// is rejected by net/url but resolved by browsers;
		// retry with slash separators.
		parsed, err = url.Parse(strings.ReplaceAll(rawURL, `\`, "/"))
		if err != nil {
			return "/", ""
		}
	}
	segments := []string{}
	for _, seg := range strings.FieldsFunc(parsed.Path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		switch {
		case hasControlOrInvalid(seg):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	// A privileged segment popped by a later ".." never
	// reached the handler; only surviving segments count,
	// and the first surviving one is recorded.
	for _, seg := range segments {
		if privilegedSegments[strings.ToLower(seg)] {
			segment = strings.ToLower(seg)
			break
		}
	}
	return "/" + strings.Join(segments, "/"), segment
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins), so aggregation
// cannot be split by padding and a label cannot inject
// Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it, so " post "
// and "P OST" are the write method they spell.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r >= 0x200b && r <= 0x200f || r == 0xfeff {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// Route is one privileged route's record in the recordings.
type Route struct {
	Template           string
	Segment            string
	Hits               int
	Identities         []string
	Methods            []string
	Successes          int
	Refusals           int
	ValidationFailures int
	WriteSuccesses     int
	Verdict            string
}

// Detail explains the route in one sentence.
func (r Route) Detail() string {
	switch r.Verdict {
	case VerdictOpen:
		return fmt.Sprintf("%s carries a privileged segment (%s) and served %d success(es) to %s with no refusal ever observed — no evidence of a role check; recordings do not carry caller roles, so a low-privilege probe must confirm", r.Template, r.Segment, r.Successes, strings.Join(r.Identities, ", "))
	case VerdictRefused:
		return fmt.Sprintf("%s carries a privileged segment (%s) and refused %d time(s) — some check exists on the route", r.Template, r.Segment, r.Refusals)
	default:
		return fmt.Sprintf("%s carries a privileged segment (%s) and showed neither success nor refusal — the recordings say nothing about its role check", r.Template, r.Segment)
	}
}

// Analyze inventories privileged routes in the recordings,
// in verdict-severity order, then template order.
func Analyze(exchanges []models.Exchange) []Route {
	type routeAgg struct {
		route      Route
		identities map[string]bool
		methods    map[string]bool
	}
	routes := map[string]*routeAgg{}
	for _, ex := range exchanges {
		template, segment := routeOf(ex.URL)
		if segment == "" {
			continue
		}
		agg, ok := routes[template]
		if !ok {
			agg = &routeAgg{
				route:      Route{Template: template, Segment: segment},
				identities: map[string]bool{},
				methods:    map[string]bool{},
			}
			routes[template] = agg
		}
		method := normalizeMethod(ex.Method)
		agg.route.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			agg.identities[label] = true
		}
		agg.methods[method] = true
		if isSuccess(ex.Status) {
			agg.route.Successes++
			if method == "PUT" || method == "PATCH" || method == "DELETE" || method == "POST" {
				agg.route.WriteSuccesses++
			}
		}
		if isRefusal(ex.Status) {
			agg.route.Refusals++
		}
		if isValidationFailure(ex.Status) {
			agg.route.ValidationFailures++
		}
	}
	out := []Route{}
	for _, agg := range routes {
		route := agg.route
		route.Identities = sortedKeys(agg.identities)
		route.Methods = sortedKeys(agg.methods)
		switch {
		case route.Successes > 0 && route.Refusals == 0:
			route.Verdict = VerdictOpen
		case route.Refusals > 0:
			route.Verdict = VerdictRefused
		default:
			route.Verdict = VerdictInconclusive
		}
		out = append(out, route)
	}
	severity := map[string]int{VerdictOpen: 0, VerdictInconclusive: 1, VerdictRefused: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		return out[i].Template < out[j].Template
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
