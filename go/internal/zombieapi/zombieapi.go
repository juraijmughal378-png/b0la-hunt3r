// Package zombieapi is the deprecated / zombie-API
// inventory over recorded traffic: OWASP API9:2023
// (Improper Inventory Management) as seen from traffic
// alone, no spec required.
//
// The world keeps shipping the same failure: an old
// version stays live after its replacement ships,
// unpatched and with weaker authentication, or a staging
// host keeps serving production-shaped data. OWASP's
// API9 entry, Prisma Cloud and Orca all name the same
// shapes — deprecated versions, zombie APIs, shadow and
// staging hosts — and the fix is always an inventory
// first: you cannot protect endpoints you have not
// recorded. This module builds that inventory from the
// recordings the operator already has.
//
// It is deliberately distinct from the two neighbours
// that touch versions:
//   - versiondrift compares authorisation asymmetry
//     across variants of one family (one variant refuses,
//     another serves). zombieapi does not look at
//     refusals at all: a still-served old version is
//     inventory even when every variant refuses alike.
//   - shadow compares traffic against a declared spec
//     (undeclared routes, declared-but-unexercised
//     operations). zombieapi needs no spec: deprecation
//     evidence and version/host sprawl are visible in
//     the traffic itself.
//
// Three evidence axes, per version-stripped family
// (ID-shaped segments collapsed, first version segment
// removed — the same family rule as versiondrift):
//   - deprecation evidence: a Deprecation or Sunset
//     response header on the exchange, or a JSON body
//     carrying "deprecated": true. Presence only —
//     header values are never read or recorded.
//   - old version still served: the family is served
//     under two or more versioned variants and the
//     oldest variant still serves successes (2xx).
//     Unversioned is not a version and is excluded
//     from the old/new comparison.
//   - non-production host: the same family is served
//     from a host whose subdomain labels carry a
//     non-production marker (staging, dev, beta, qa,
//     test, sandbox, uat, demo, partner, preview, or a
//     hyphen-affixed form such as staging-eu) while
//     also served from a host without one.
//
// A verdict is a signal, never a finding: a deprecated
// endpoint may be intentionally kept for one legacy
// client, an old version may enforce the same policy,
// and a staging host may serve only synthetic data.
// Confirmation needs the operator to check the family
// against the live inventory and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated. Values
// are never recorded — only templates, version names,
// host names, identities and counts. Response bodies
// are parsed only to find the "deprecated" key; no body
// text is kept.
package zombieapi

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	versionRe  = regexp.MustCompile(`^v(\d+)(?:\.(\d+))?$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictDeprecatedServed = "zombie_deprecated_served"
	VerdictOldVersionServed = "zombie_old_version_served"
	VerdictNonProdHost      = "zombie_nonprod_host_served"
)

// VariantUnversioned names the variant with no version
// segment in its path.
const VariantUnversioned = "unversioned"

// nonProdMarkers are subdomain labels that mark a host
// as non-production. Hyphen-affixed forms (staging-eu,
// api-staging) count as well.
var nonProdMarkers = map[string]bool{
	"staging": true, "stage": true, "dev": true,
	"development": true, "beta": true, "qa": true,
	"test": true, "sandbox": true, "uat": true,
	"demo": true, "partner": true, "preview": true,
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func isVersionSegment(segment string) bool {
	lowered := strings.ToLower(segment)
	return versionRe.MatchString(lowered) || lowered == "beta" || lowered == "legacy"
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// versionRank orders version variants oldest first:
// legacy/beta sort below v1; vN sorts numerically, with
// a minor component breaking ties. Unversioned ranks -1
// and is excluded from old/new comparisons.
func versionRank(variant string) int {
	switch variant {
	case "legacy":
		return 0
	case "beta":
		return 1
	case VariantUnversioned:
		return -1
	}
	m := versionRe.FindStringSubmatch(variant)
	if m == nil {
		return -1
	}
	major := atoi(m[1])
	minor := 0
	if m[2] != "" {
		minor = atoi(m[2])
	}
	return 1000 + major*100000 + minor
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// familyOf derives the version-stripped family template
// and the variant from a URL path: ID-shaped segments
// collapse to {id}, and the first version segment is
// removed and named as the variant (unversioned when
// there is none).
func familyOf(rawURL string) (template, variant string) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/", VariantUnversioned
	}
	segments := []string{}
	variant = VariantUnversioned
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if variant == VariantUnversioned && isVersionSegment(seg) {
			variant = strings.ToLower(seg)
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/"), variant
}

// isNonProdHost reports whether the host's subdomain
// labels (all labels except the last two) carry a
// non-production marker. IP hosts and bare domains are
// never non-production by this rule.
func isNonProdHost(host string) bool {
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	if net.ParseIP(hostname) != nil {
		return false
	}
	parts := strings.Split(strings.ToLower(hostname), ".")
	if len(parts) < 3 {
		return false
	}
	for _, label := range parts[:len(parts)-2] {
		if nonProdMarkers[label] {
			return true
		}
		for marker := range nonProdMarkers {
			if strings.HasPrefix(label, marker+"-") || strings.HasSuffix(label, "-"+marker) {
				return true
			}
		}
	}
	return false
}

// deprecatedResponse reports whether the exchange
// carries deprecation evidence: a Deprecation or Sunset
// response header present, or a JSON response body with
// a "deprecated": true key. Header values are never
// read; only presence is evidence.
func deprecatedResponse(ex models.Exchange) bool {
	if models.HasHeader(ex.ResponseHeaders, "deprecation") ||
		models.HasHeader(ex.ResponseHeaders, "sunset") {
		return true
	}
	if ex.ResponseBody == "" {
		return false
	}
	parsed, err := jsonx.Parse([]byte(ex.ResponseBody))
	if err != nil {
		return false
	}
	return hasDeprecatedTrue(parsed, 0)
}

func hasDeprecatedTrue(value any, depth int) bool {
	if depth > 4 {
		return false
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for key, child := range v.Values {
			if strings.EqualFold(key, "deprecated") {
				if b, ok := child.(bool); ok && b {
					return true
				}
			}
			if hasDeprecatedTrue(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasDeprecatedTrue(child, depth+1) {
				return true
			}
		}
	}
	return false
}

// Entry is one family's zombie-API inventory row.
type Entry struct {
	Template    string // version-stripped, ID-collapsed path template
	Methods     []string
	Verdict     string
	Oldest      string // oldest versioned variant, "" when none
	Newest      string // newest versioned variant, "" when none
	NonProdHost string // non-production host, "" when none
	ProdHost    string // production-looking host, "" when none
	Deprecated  bool
	Identities  []string
	Hits        int
	Statuses    []int
	// LowTraffic marks a family seen exactly once in a
	// recording large enough to judge rarity (see
	// lowTrafficMinExchanges): a single hit there could
	// be a canary route or a rarely-used endpoint rather
	// than a forgotten one, so the Detail says so.
	LowTraffic bool
}

// lowTrafficMinExchanges is the recording size above
// which a single-hit family counts as low-traffic. In a
// smaller recording every family is rare by construction,
// so no judgement is made there.
const lowTrafficMinExchanges = 50

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), methods %s, identities %s, statuses %s",
		e.Hits, strings.Join(e.Methods, ", "), strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	fix := "fix if confirmed: retire the old version deliberately with a sunset date, route all traffic through the gateway inventory, and require a spec entry for every route in CI"
	note := ""
	if e.LowTraffic {
		note = " — seen once in a large recording: could be a canary or a rarely-hit route, confirm it is not intentional before retiring"
	}
	switch e.Verdict {
	case VerdictDeprecatedServed:
		return fmt.Sprintf("%s is served with deprecation evidence (Deprecation/Sunset header or deprecated marker in the response) (%s) — signal only: the endpoint is marked end-of-life yet still answers; %s%s",
			e.Template, seen, fix, note)
	case VerdictOldVersionServed:
		return fmt.Sprintf("%s is served under versions %s to %s and the oldest version %s still serves successes (%s) — signal only: an old version stays live after its replacement shipped; %s%s",
			e.Template, e.Oldest, e.Newest, e.Oldest, seen, fix, note)
	default:
		return fmt.Sprintf("%s is served from non-production host %s as well as %s (%s) — signal only: a staging/dev host answers the same family; check it carries no production data and the same controls; %s%s",
			e.Template, e.NonProdHost, e.ProdHost, seen, fix, note)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, fmt.Sprintf("%d", s))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories zombie APIs in the recordings:
// one entry per family with deprecation evidence, a
// still-served old version, or non-production-host
// sprawl, loudest verdict first, then template order.
func Analyze(exchanges []models.Exchange) []Entry {
	type versionAgg struct {
		successes int
		hits      int
	}
	type agg struct {
		methods    map[string]bool
		identities map[string]bool
		statuses   map[int]bool
		versions   map[string]*versionAgg
		deprecated bool
		successes  int
		nonProd    map[string]bool
		prod       map[string]bool
		hits       int
	}
	families := map[string]*agg{}
	for _, ex := range exchanges {
		template, variant := familyOf(ex.URL)
		a, ok := families[template]
		if !ok {
			a = &agg{
				methods:    map[string]bool{},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				versions:   map[string]*versionAgg{},
				nonProd:    map[string]bool{},
				prod:       map[string]bool{},
			}
			families[template] = a
		}
		a.hits++
		a.methods[strings.ToUpper(strings.TrimSpace(ex.Method))] = true
		a.identities[ex.IdentityLabel] = true
		a.statuses[ex.Status] = true
		va, ok := a.versions[variant]
		if !ok {
			va = &versionAgg{}
			a.versions[variant] = va
		}
		va.hits++
		if isSuccess(ex.Status) {
			va.successes++
		}
		if isSuccess(ex.Status) {
			a.successes++
		}
		if deprecatedResponse(ex) {
			a.deprecated = true
		}
		if host := hostOf(ex.URL); host != "" && isSuccess(ex.Status) {
			if isNonProdHost(host) {
				a.nonProd[strings.ToLower(host)] = true
			} else {
				a.prod[strings.ToLower(host)] = true
			}
		}
	}
	out := []Entry{}
	for template, a := range families {
		// Oldest/newest versioned variants, by rank.
		versioned := []string{}
		for variant := range a.versions {
			if versionRank(variant) >= 0 {
				versioned = append(versioned, variant)
			}
		}
		sort.Slice(versioned, func(i, j int) bool {
			if versionRank(versioned[i]) != versionRank(versioned[j]) {
				return versionRank(versioned[i]) < versionRank(versioned[j])
			}
			return versioned[i] < versioned[j]
		})
		var oldest, newest string
		oldServed := false
		if len(versioned) >= 2 {
			oldest, newest = versioned[0], versioned[len(versioned)-1]
			oldServed = a.versions[oldest].successes > 0
		}
		nonProdHost, prodHost := "", ""
		if len(a.nonProd) > 0 && len(a.prod) > 0 {
			nonProdHost = sortedKeys(a.nonProd)[0]
			prodHost = sortedKeys(a.prod)[0]
		}
		e := Entry{
			Template:    template,
			Methods:     sortedKeys(a.methods),
			Identities:  sortedKeys(a.identities),
			Statuses:    sortedStatuses(a.statuses),
			Hits:        a.hits,
			Oldest:      oldest,
			Newest:      newest,
			NonProdHost: nonProdHost,
			ProdHost:    prodHost,
			Deprecated:  a.deprecated,
			LowTraffic:  len(exchanges) >= lowTrafficMinExchanges && a.hits == 1,
		}
		switch {
		case a.deprecated && a.successes > 0:
			e.Verdict = VerdictDeprecatedServed
		case oldServed:
			e.Verdict = VerdictOldVersionServed
		case nonProdHost != "":
			e.Verdict = VerdictNonProdHost
		default:
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		return out[i].Template < out[j].Template
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictDeprecatedServed:
		return 0
	case VerdictOldVersionServed:
		return 1
	default:
		return 2
	}
}

func hostOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Host
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}
