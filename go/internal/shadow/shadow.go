// Package shadow is the spec↔runtime drift inventory over a
// spec and recorded traffic: the extra build of 2026-12-08,
// from that day's research note
// (hidden_files/research/research-2026-12-08.md §3, steering
// item 4).
//
// AccuKnox's 2026 API-security survey names the inventory
// problem plainly: shadow, zombie and orphan endpoints linger
// after deprecation, and inventories built from specs alone
// are incomplete. The coverage module already answers one
// direction — which declared operations the recordings never
// exercised. This module answers both directions as one
// drift report:
//
//   - shadow routes: recorded (method, template) pairs that
//     match no operation the spec declares — traffic the
//     documented inventory does not know exists. An
//     undocumented route that serves 2xx and never refuses is
//     the signal: whatever review the declared operations
//     went through, this route was not in it.
//   - zombie operations: declared operations no recording
//     ever exercised — documented surface that may be dead,
//     deprecated-but-live, or simply untested; the recordings
//     cannot tell which, and the module does not pretend to.
//
// Matching reuses coverage.OperationForURL, so a recorded
// exchange belongs to a declared operation exactly when the
// coverage module says it does — the two inventories can
// never disagree about what matched. Shadow templates
// collapse ID-shaped path segments to {id}, so fifty calls
// to /api/admin/users/1..50 are one shadow route, not fifty.
//
// Verdicts per shadow route:
//   - shadow_route_open: successes observed, no refusal
//     (401/403/404) ever — undocumented and serving.
//   - shadow_route_refused: at least one refusal observed —
//     some check exists, or the route is dead; either way it
//     pushed back at least once.
//   - shadow_route_inconclusive: neither success nor refusal
//     observed (only other 4xx/5xx/3xx outcomes).
//
// Zombie operations carry the single verdict
// zombie_operation; their count against the exercised count
// is the drift summary.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel rule. A shadow route may be a health check, a
// deliberately undocumented internal route, or spec lag; a
// zombie operation may be perfectly alive and merely
// unrecorded. The module proves drift between the declared
// inventory and the observed one. Whether a shadow route
// enforces ownership needs cross-identity probes (Week 3
// traffic, stopped by the user) and the Week 4 oracle.
//
// Guardrails: pure and offline, spec + recorded exchanges
// only, no network I/O, inputs never mutated. Values are
// never recorded — only templates, methods, identities and
// counts.
package shadow

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)
)

// Shadow-route verdicts, in reporting (severity) order.
const (
	VerdictShadowOpen         = "shadow_route_open"
	VerdictShadowInconclusive = "shadow_route_inconclusive"
	VerdictShadowRefused      = "shadow_route_refused"
)

// VerdictZombie is the single zombie-operation verdict.
const VerdictZombie = "zombie_operation"

func isIDShaped(segment string) bool {
	if numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) {
		return true
	}
	// Opaque/separator-bearing IDs (a1b2c3d4e5,
	// wallet-abcdef-123): 8+ chars, letters+digits,
	// separators allowed — printing one verbatim would
	// leak the identifier value.
	if len(segment) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range segment {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// pathTemplate renders a URL path with ID-shaped segments
// collapsed, and reports whether any segment was an ID.
func pathTemplate(rawURL string) (string, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/", false
	}
	segments := []string{}
	hasID := false
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if models.IsTokenPathSegment(seg) {
			segments = append(segments, "{redacted}")
		} else if isIDShaped(seg) {
			segments = append(segments, "{id}")
			hasID = true
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/"), hasID
}

// ShadowRoute is one recorded route the spec does not
// declare, with its traffic record and verdict.
type ShadowRoute struct {
	Method      string
	Template    string
	Hits        int
	Identities  []string
	Successes   int
	Refusals    int
	HasObjectID bool
	Verdict     string
}

// Detail explains the shadow route in one sentence.
func (s ShadowRoute) Detail() string {
	switch s.Verdict {
	case VerdictShadowOpen:
		return fmt.Sprintf("%s %s is not declared in the spec and served %d success(es) with no refusal ever observed — undocumented and serving; whatever review the declared operations went through, this route was not in it", s.Method, s.Template, s.Successes)
	case VerdictShadowRefused:
		return fmt.Sprintf("%s %s is not declared in the spec and refused %d time(s) — some check exists, or the route is dead; either way it pushed back", s.Method, s.Template, s.Refusals)
	default:
		return fmt.Sprintf("%s %s is not declared in the spec and showed neither success nor refusal — the recordings say nothing about its checks", s.Method, s.Template)
	}
}

// ZombieOp is one declared operation no recording exercised.
type ZombieOp struct {
	Operation models.Operation
	Verdict   string
}

// Report is the whole drift inventory: shadow routes, zombie
// operations, and the counts they came from.
type Report struct {
	SpecOperations   int
	ExercisedOps     int
	Exchanges        int
	MatchedExchanges int
	Shadow           []ShadowRoute
	Zombie           []ZombieOp
}

// Analyze inventories spec↔runtime drift: recorded routes
// matching no declared operation (shadow), and declared
// operations no recording exercised (zombie).
func Analyze(spec map[string]any, exchanges []models.Exchange) Report {
	operations := coverage.SpecOperations(spec)
	report := Report{
		SpecOperations: len(operations),
		Exchanges:      len(exchanges),
		Shadow:         []ShadowRoute{},
		Zombie:         []ZombieOp{},
	}
	for _, entry := range coverage.CoverageReport(operations, exchanges) {
		if entry.Hits > 0 {
			report.ExercisedOps++
		} else {
			report.Zombie = append(report.Zombie, ZombieOp{Operation: entry.Operation, Verdict: VerdictZombie})
		}
	}
	type routeAgg struct {
		route      ShadowRoute
		identities map[string]bool
	}
	routes := map[string]*routeAgg{}
	for _, ex := range exchanges {
		if coverage.OperationForURL(operations, ex.Method, ex.URL) != nil {
			report.MatchedExchanges++
			continue
		}
		method := strings.ToUpper(ex.Method)
		template, hasID := pathTemplate(ex.URL)
		key := method + " " + template
		agg, ok := routes[key]
		if !ok {
			agg = &routeAgg{
				route:      ShadowRoute{Method: method, Template: template, HasObjectID: hasID},
				identities: map[string]bool{},
			}
			routes[key] = agg
		}
		if hasID {
			agg.route.HasObjectID = true
		}
		agg.route.Hits++
		agg.identities[ex.IdentityLabel] = true
		if isSuccess(ex.Status) {
			agg.route.Successes++
		}
		if isRefusal(ex.Status) {
			agg.route.Refusals++
		}
	}
	for _, agg := range routes {
		route := agg.route
		route.Identities = sortedKeys(agg.identities)
		switch {
		case route.Successes > 0 && route.Refusals == 0:
			route.Verdict = VerdictShadowOpen
		case route.Refusals > 0:
			route.Verdict = VerdictShadowRefused
		default:
			route.Verdict = VerdictShadowInconclusive
		}
		report.Shadow = append(report.Shadow, route)
	}
	severity := map[string]int{
		VerdictShadowOpen:         0,
		VerdictShadowInconclusive: 1,
		VerdictShadowRefused:      2,
	}
	sort.Slice(report.Shadow, func(i, j int) bool {
		a, b := report.Shadow[i], report.Shadow[j]
		if severity[a.Verdict] != severity[b.Verdict] {
			return severity[a.Verdict] < severity[b.Verdict]
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		return a.Method < b.Method
	})
	return report
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
