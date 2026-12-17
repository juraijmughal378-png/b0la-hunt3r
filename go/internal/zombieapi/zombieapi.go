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
// text is kept. Families group within one registrable
// domain (or one IP / hostless recording): a verdict is
// never assembled across unrelated hosts. Path spelling
// is normalised before grouping — dot segments,
// backslash separators and matrix parameters are not new
// families, and version spellings canonicalise (v02,
// V2 and v2.0 are all v2), so spelling alone fabricates
// no old/new pair.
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
	versionRe  = regexp.MustCompile(`^v(\d{1,6})(?:\.(\d{1,6}))?$`)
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
	return 1000 + major*1000000 + minor
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// stripControls replaces control characters (and the
// Unicode line/paragraph separators) with spaces, so a
// smuggled newline in a label, method or path segment
// cannot inject a line into Detail output.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// cleanIdentity normalises an identity label for
// grouping and display: padding and control characters
// do not make a new identity, and an empty label is no
// identity at all.
func cleanIdentity(label string) string {
	return strings.Join(strings.Fields(stripControls(label)), " ")
}

// cleanMethod normalises a method for grouping and
// display: the first token, upper-cased; padding or a
// smuggled second line does not make a new method.
func cleanMethod(method string) string {
	fields := strings.Fields(stripControls(method))
	if len(fields) == 0 {
		return ""
	}
	return strings.ToUpper(fields[0])
}

// canonicalVariant names a version segment canonically:
// v02, V2 and v2.0 are all v2, v2.01 is v2.1. Spelling
// alone must not fabricate an old/new pair.
func canonicalVariant(segment string) (string, bool) {
	lowered := strings.ToLower(segment)
	if lowered == "beta" || lowered == "legacy" {
		return lowered, true
	}
	m := versionRe.FindStringSubmatch(lowered)
	if m == nil {
		return "", false
	}
	major := strings.TrimLeft(m[1], "0")
	if major == "" {
		major = "0"
	}
	minor := strings.TrimLeft(m[2], "0")
	if minor == "" {
		return "v" + major, true
	}
	return "v" + major + "." + minor, true
}

// sensitiveSegmentNames are name=value path segment
// names whose value is a credential by construction,
// however short: the value never reaches a template.
var sensitiveSegmentNames = map[string]bool{
	"token": true, "accesstoken": true, "refreshtoken": true,
	"idtoken": true, "session": true, "sessionid": true,
	"jsessionid": true, "phpsessid": true, "auth": true,
	"authorization": true, "password": true, "passwd": true,
	"pwd": true, "secret": true, "apikey": true,
	"privatekey": true, "credential": true, "credentials": true,
	"otp": true, "authcode": true, "verificationcode": true,
}

// foldSegment renders one surviving path segment for a
// template: ID-shaped collapses to {id}, a sensitive
// name=value keeps only its name, and the shared token
// rule folds the rest.
func foldSegment(seg string) string {
	if isIDShaped(seg) {
		return "{id}"
	}
	if i := strings.Index(seg, "="); i > 0 {
		name := seg[:i]
		normalised := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
		if sensitiveSegmentNames[normalised] {
			if models.FoldPathSegment(name) != name {
				return "{redacted}"
			}
			return name + "={redacted}"
		}
	}
	return models.FoldPathSegment(seg)
}

// normalisedSegments splits a decoded URL path into
// route segments with spelling normalised: backslash
// is a separator, matrix parameters (;jsessionid=...)
// are dropped with their values, dot segments resolve,
// and padding/control characters are stripped. A
// double-encoded segment stays a route word: one
// decoding pass (url.Parse) is the recorded path.
func normalisedSegments(path string) []string {
	segments := []string{}
	for _, raw := range strings.Split(path, "/") {
		for _, seg := range strings.Split(raw, "\\") {
			if i := strings.Index(seg, ";"); i >= 0 {
				seg = seg[:i]
			}
			seg = strings.TrimSpace(stripControls(seg))
			switch seg {
			case "":
				continue
			case ".":
				continue
			case "..":
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
				continue
			}
			segments = append(segments, seg)
		}
	}
	return segments
}

// familyOf derives the version-stripped family template
// and the variant from a URL path: ID-shaped segments
// collapse to {id}, and the first version segment is
// removed and named (canonically) as the variant
// (unversioned when there is none).
func familyOf(rawURL string) (template, variant string) {
	template, variant, _, _ = parseExchangeURL(rawURL)
	return template, variant
}

// parseExchangeURL is familyOf plus the raw host, from
// one parse of the recorded URL. ok is false for a
// malformed URL, or one with neither host nor path:
// such an exchange names no family, and deprecation
// evidence on it must not verdict a template "/".
func parseExchangeURL(rawURL string) (template, variant, host string, ok bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Host == "" && parsed.Path == "") {
		return "/", VariantUnversioned, "", false
	}
	segments := []string{}
	variant = VariantUnversioned
	for _, seg := range normalisedSegments(parsed.Path) {
		if variant == VariantUnversioned {
			if canonical, ok := canonicalVariant(seg); ok {
				variant = canonical
				continue
			}
		}
		segments = append(segments, foldSegment(seg))
	}
	return "/" + strings.Join(segments, "/"), variant, parsed.Host, true
}

// splitHost separates a recorded host into hostname
// and port (either may be empty).
func splitHost(host string) (hostname, port string) {
	if h, p, err := net.SplitHostPort(host); err == nil {
		return h, p
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), ""
}

// normaliseHost lowercases a host and drops a trailing
// dot, keeping any port: spelling does not make a new
// host in the inventory. A token-shaped label is
// redacted: it is a value, not host structure.
func normaliseHost(host string) string {
	hostname, port := splitHost(host)
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if net.ParseIP(hostname) == nil {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if models.IsTokenPathSegment(label) {
				labels[i] = "{redacted}"
			}
		}
		hostname = strings.Join(labels, ".")
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
	}
	if port != "" {
		return hostname + ":" + port
	}
	return hostname
}

// sharedSuffixes are public-suffix-like endings under
// which each subdomain is a different tenant: the
// registrable domain sits one label above them.
var sharedSuffixes = []string{
	"github.io", "gitlab.io", "herokuapp.com",
	"netlify.app", "vercel.app", "appspot.com",
	"azurewebsites.net", "cloudfront.net",
	"s3.amazonaws.com",
}

// registrableDomain approximates the registrable domain
// of a host: the last two labels, three under a
// second-level public suffix (example.co.uk), one above
// a shared-hosting suffix (alice.github.io). IP hosts
// and single labels are their own domain; a hostless
// recording groups under "". Families group within one
// registrable domain, so no verdict is assembled across
// unrelated services.
func registrableDomain(host string) string {
	hostname, _ := splitHost(host)
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if hostname == "" || net.ParseIP(hostname) != nil {
		return hostname
	}
	parts := strings.Split(hostname, ".")
	if len(parts) <= 2 {
		return hostname
	}
	for _, suffix := range sharedSuffixes {
		if strings.HasSuffix(hostname, "."+suffix) {
			n := strings.Count(suffix, ".") + 2
			if len(parts) > n {
				return strings.Join(parts[len(parts)-n:], ".")
			}
			return hostname
		}
	}
	// example.co.uk / example.com.au: a two-letter TLD
	// under a generic second level keeps three labels.
	switch parts[len(parts)-2] {
	case "co", "com", "org", "net", "ac", "gov", "edu":
		if len(parts[len(parts)-1]) == 2 {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// isNonProdHost reports whether the host's subdomain
// labels (the labels above its registrable domain)
// carry a non-production marker. IP hosts and bare or
// registrable domains are never non-production by this
// rule: staging.co.uk is a domain, not a staging
// subdomain.
func isNonProdHost(host string) bool {
	hostname, _ := splitHost(host)
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if hostname == "" || net.ParseIP(hostname) != nil {
		return false
	}
	parts := strings.Split(hostname, ".")
	domainLabels := strings.Count(registrableDomain(host), ".") + 1
	if len(parts) <= domainLabels {
		return false
	}
	for _, label := range parts[:len(parts)-domainLabels] {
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
	// A huge body with no marker spelling is not parsed
	// at all. An escaped key ("depre\u0063ated") carries
	// a \u escape, so that spelling still parses.
	if !containsFoldASCII(ex.ResponseBody, "deprecated") &&
		!strings.Contains(ex.ResponseBody, `\u`) {
		return false
	}
	parsed, err := jsonx.Parse([]byte(ex.ResponseBody))
	if err != nil {
		return false
	}
	return hasDeprecatedTrue(parsed, 0)
}

// containsFoldASCII reports whether s contains the
// lowercase ASCII needle, case-insensitively, without
// allocating a lowered copy of a possibly huge body.
func containsFoldASCII(s, needle string) bool {
	for i := 0; i+len(needle) <= len(s); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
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

// displayField renders one interpolated Detail field on
// a single line, however the entry was constructed.
func displayField(s string) string {
	return strings.Join(strings.Fields(stripControls(s)), " ")
}

// displayList renders a Detail list, "none" when empty
// rather than a blank.
func displayList(list []string) string {
	cleaned := make([]string, 0, len(list))
	for _, item := range list {
		if item = displayField(item); item != "" {
			cleaned = append(cleaned, item)
		}
	}
	if len(cleaned) == 0 {
		return "none"
	}
	return strings.Join(cleaned, ", ")
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), methods %s, identities %s, statuses %s",
		e.Hits, displayList(e.Methods), displayList(e.Identities), joinStatuses(e.Statuses))
	fix := "fix if confirmed: retire the old version deliberately with a sunset date, route all traffic through the gateway inventory, and require a spec entry for every route in CI"
	note := ""
	if e.LowTraffic {
		note = " — seen once in a large recording: could be a canary or a rarely-hit route, confirm it is not intentional before retiring"
	}
	switch e.Verdict {
	case VerdictDeprecatedServed:
		return fmt.Sprintf("%s is served with deprecation evidence (Deprecation/Sunset header or deprecated marker in the response) (%s) — signal only: the endpoint is marked end-of-life yet still answers; %s%s",
			displayField(e.Template), seen, fix, note)
	case VerdictOldVersionServed:
		return fmt.Sprintf("%s is served under versions %s to %s and the oldest version %s still serves successes (%s) — signal only: an old version stays live after its replacement shipped; %s%s",
			displayField(e.Template), displayField(e.Oldest), displayField(e.Newest), displayField(e.Oldest), seen, fix, note)
	default:
		return fmt.Sprintf("%s is served from non-production host %s as well as %s (%s) — signal only: a staging/dev host answers the same family; check it carries no production data and the same controls; %s%s",
			displayField(e.Template), displayField(e.NonProdHost), displayField(e.ProdHost), seen, fix, note)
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
		template   string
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
	// Families group within one registrable domain:
	// the same template on unrelated hosts is different
	// services, and no verdict is assembled across them.
	type familyKey struct {
		domain   string
		template string
	}
	families := map[familyKey]*agg{}
	for _, ex := range exchanges {
		template, variant, host, ok := parseExchangeURL(ex.URL)
		if !ok {
			continue
		}
		key := familyKey{domain: registrableDomain(host), template: template}
		a, ok := families[key]
		if !ok {
			a = &agg{
				template:   template,
				methods:    map[string]bool{},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				versions:   map[string]*versionAgg{},
				nonProd:    map[string]bool{},
				prod:       map[string]bool{},
			}
			families[key] = a
		}
		a.hits++
		if method := cleanMethod(ex.Method); method != "" {
			a.methods[method] = true
		}
		if identity := cleanIdentity(ex.IdentityLabel); identity != "" {
			a.identities[identity] = true
		}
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
		if host != "" && isSuccess(ex.Status) {
			if isNonProdHost(host) {
				a.nonProd[normaliseHost(host)] = true
			} else {
				a.prod[normaliseHost(host)] = true
			}
		}
	}
	out := []Entry{}
	for _, a := range families {
		// Oldest/newest versioned variants, by rank.
		// Ranks are computed once, not per comparison:
		// a recording with thousands of distinct version
		// spellings must not re-run the regex in the sort.
		versioned := []string{}
		ranks := map[string]int{}
		for variant := range a.versions {
			if r := versionRank(variant); r >= 0 {
				versioned = append(versioned, variant)
				ranks[variant] = r
			}
		}
		sort.Slice(versioned, func(i, j int) bool {
			if ranks[versioned[i]] != ranks[versioned[j]] {
				return ranks[versioned[i]] < ranks[versioned[j]]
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
			Template:    a.template,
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
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		// Same template on several domains: order by the
		// remaining observable fields so reversed input
		// and map order cannot change the output. Entries
		// equal on all of these are interchangeable.
		a, b := out[i], out[j]
		if a.Oldest != b.Oldest {
			return a.Oldest < b.Oldest
		}
		if a.Newest != b.Newest {
			return a.Newest < b.Newest
		}
		if a.NonProdHost != b.NonProdHost {
			return a.NonProdHost < b.NonProdHost
		}
		if a.ProdHost != b.ProdHost {
			return a.ProdHost < b.ProdHost
		}
		if a.Hits != b.Hits {
			return a.Hits < b.Hits
		}
		if aj, bj := strings.Join(a.Identities, ","), strings.Join(b.Identities, ","); aj != bj {
			return aj < bj
		}
		if aj, bj := strings.Join(a.Methods, ","), strings.Join(b.Methods, ","); aj != bj {
			return aj < bj
		}
		return joinStatuses(a.Statuses) < joinStatuses(b.Statuses)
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
