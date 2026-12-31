// Package beaconguard inventories navigator.sendBeacon
// shapes in recorded HTML/JS bodies whose URL argument
// is a string literal.
//
// Why it matters: sendBeacon is the fire-and-forget
// exfiltration-shaped API — it queues a POST that
// survives page unload, needs no response handling, and
// is the standard analytics/telemetry channel. A beacon
// to another host is usually a tracker, but it is also
// exactly how a compromised page ships data out; an
// https page beaconing to http hands the payload to the
// network in cleartext. Both are worth inventorying
// beside the same-origin shapes.
//
// Verdicts:
//   - beaconguard_http_downgrade (loud): https page,
//     literal http beacon target.
//   - beaconguard_cross_origin (quiet): literal target
//     on another host — the tracker shape.
//   - beaconguard_same_origin (quiet): literal
//     same-origin target — the ordinary shape.
//
// Literal URL arguments only; the data argument is never
// inspected or recorded. Non-http(s) literal schemes are
// skipped. Target categories are recorded; target URLs
// and hosts never are. Signals, not findings: cross-
// origin beacons are how legitimate analytics work — a
// human confirms the destination is expected.
package beaconguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictHTTPDowngrade = "beaconguard_http_downgrade"
	VerdictCrossOrigin   = "beaconguard_cross_origin"
	VerdictSameOrigin    = "beaconguard_same_origin"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated beaconguard signal. Shapes carries
// category shapes only — never target URLs, hosts or
// argument values.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	e.Hits = reviewClampNonNeg(e.Hits)
	e.Statuses = reviewCleanStatuses(e.Statuses)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewShapes(e.Shapes, "sendBeacon:http-downgrade", "sendBeacon:cross-origin", "sendBeacon:same-origin"), ", ")
	switch e.Verdict {
	case VerdictHTTPDowngrade:
		return fmt.Sprintf("%s %s is an https page beaconing to a literal http target (%s) — the payload downgrades to cleartext; fix if confirmed: beacon to the https target; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s beacons to a literal cross-origin target (%s) — the tracker shape; signal only: legitimate analytics look like this, a human confirms the destination is expected; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOrigin:
		return fmt.Sprintf("%s %s beacons to a literal same-origin target (%s) — the ordinary shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s beacon shape (%s) — unjudged verdict, no claim made; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and
// blanking controls, so padded spellings aggregate and
// no label can inject Detail lines.
func normalizeLabel(label string) string { return reviewLabel(label) }

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string { return reviewMethod(method) }

// Analyze inventories navigator.sendBeacon in served HTML/JS
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := normalizeMethod(ex.Method)
			key := strings.Join([]string{reviewOrigin(page), method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			if identity := normalizeLabel(ex.IdentityLabel); identity != "" {
				g.identities[identity] = true
			}
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

var beaconRe = regexp.MustCompile(`navigator\s*(?:(?:\?\.\s*|\.\s*)sendBeacon|(?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\])\s*(?:\?\.)?\s*\(`)

// scan inventories one body over its executable JS
// snippets only (script elements and handler attributes;
// inert markup and prose never scan). add records one hit.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		scanSnippet(snippet, page, add)
	}
}

var (
	beaconCallRe = regexp.MustCompile(`navigator\s*(?:(?:\?\.\s*|\.\s*)sendBeacon|(?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\])\s*(?:\?\.)?\s*\.\s*(call|apply)\s*\(`)
	// .bind(thisArg)(url) executes sendBeacon too; a URL
	// pre-bound as bind's second argument is the queued URL.
	beaconBindCallRe = regexp.MustCompile(`navigator\s*(?:(?:\?\.\s*|\.\s*)sendBeacon|(?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\])\s*(?:\?\.)?\s*\.\s*bind\s*(\([^()]*\))\s*(?:\?\.)?\s*\(`)
	// Local bindings of the name navigator: declarations,
	// parameters (function/arrow), destructuring and
	// array-pattern bindings, catch bindings, imports.
	shadowDeclRe = regexp.MustCompile(`\b(?:const|let|var|class|function|import|catch)\s*\(?\s*navigator\b|\bfunction\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\([^)]*\bnavigator\b|\bimport\s*\{[^}]*\bnavigator\b|\bnavigator\s*=>|\([^)]*\bnavigator\b[^)]*\)\s*=>|\b(?:const|let|var)\s*(?:\{(?:[^}]*?,)?\s*navigator\s*(?:[,}=])|\{[^}]*:\s*navigator\s*(?:[,}=])|\[(?:[^\]]*?,)?\s*navigator\s*(?:[,=\]]))|\bcatch\s*\(\s*\{[^}]*\bnavigator\b`)
	// Declarations that bind the platform object itself
	// do not shadow it.
	declGlobalRe  = regexp.MustCompile(`\b(?:const|let|var)\s+(?:navigator\s*=\s*(?:(?:(?:window|self|globalThis|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*navigator\b|\{\s*navigator\s*(?:=[^}]*)?\}\s*=\s*(?:(?:window|self|globalThis|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*))`)
	aliasRecvRe   = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*((?:(?:(?:window|self|globalThis|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*)navigator\b(\s*(?:\?\.\s*|\.\s*)sendBeacon|\s*(?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\])?`)
	destructureRe = regexp.MustCompile(`\b(?:const|let|var)\s*\{\s*sendBeacon\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^}]*)?\}\s*=\s*((?:(?:(?:window|self|globalThis|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*)navigator\b`)
)

// navigatorShadowed reports whether the snippet declares
// its own navigator (a local binding shadows the platform
// object snippet-wide; qualified window.navigator still
// counts, and a declaration from the global does not
// shadow).
func navigatorShadowed(code string) bool {
	if declGlobalRe.MatchString(code) &&
		len(shadowDeclRe.FindAllString(code, -1)) <=
			len(declGlobalRe.FindAllString(code, -1)) {
		return false
	}
	return shadowDeclRe.MatchString(code)
}

// qualifierChainRe is a global/frame qualifier chain
// ending just before a navigator match: window.,
// top., frames[0]., window[0][1]. (2026-12-28c).
var qualifierChainRe = regexp.MustCompile(
	`(?:(?:window|self|globalThis|top|parent|frames|opener|contentWindow)(?:\s*\[\s*[0-9]+\s*\])*\s*\??\.\s*)+$`)

// qualifierOK reports whether a navigator match at pos is
// the platform object: bare, or qualified by a global
// object spelling. foo.navigator is somebody else's
// property, and a chain glued to a member (foo.top.) or
// a longer identifier (mywindow[0].) is not the global.
func qualifierOK(code string, pos int, shadowed bool) bool {
	p := pos - 1
	for p >= 0 && (code[p] == ' ' || code[p] == '\t' || code[p] == '\n' || code[p] == '\r') {
		p--
	}
	if p < 0 || code[p] != '.' {
		return !shadowed
	}
	loc := qualifierChainRe.FindStringIndex(code[:pos])
	if loc == nil {
		return false
	}
	if loc[0] > 0 && (isIdentByte(code[loc[0]-1]) || code[loc[0]-1] == '.') {
		return false
	}
	return true
}

func scanSnippet(snippet string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	code, literals := lexJS(snippet)
	code, literals = review29bNormalize(code, literals)
	shadowed := navigatorShadowed(code)
	record := func(literal string) {
		target := targetKind(page, literal)
		shape := "sendBeacon:" + target
		switch target {
		case "http-downgrade":
			add(VerdictHTTPDowngrade, true, shape)
		case "cross-origin":
			add(VerdictCrossOrigin, false, shape)
		case "same-origin":
			add(VerdictSameOrigin, false, shape)
		}
		// Script/data/other schemes and unparseable
		// literals are not beacon shapes.
	}
	for _, m := range beaconRe.FindAllStringSubmatchIndex(code, -1) {
		if identBefore(code, m[0]) || !qualifierOK(code, m[0], shadowed) {
			continue
		}
		if m[2] >= 0 {
			if name, ok := placeholderValue(code, m[2], m[3], literals); !ok || name != "sendBeacon" {
				continue
			}
		}
		if literal, ok := literalArg(code, m[1], literals); ok {
			record(literal)
		}
	}
	// navigator.sendBeacon.call(navigator, 'url') and the
	// apply array spelling.
	for _, m := range beaconCallRe.FindAllStringSubmatchIndex(code, -1) {
		if identBefore(code, m[0]) || !qualifierOK(code, m[0], shadowed) {
			continue
		}
		if m[2] >= 0 {
			if name, ok := placeholderValue(code, m[2], m[3], literals); !ok || name != "sendBeacon" {
				continue
			}
		}
		if literal, ok := literalAfterFirstArg(code, m[1], code[m[4]:m[5]] == "apply", literals); ok {
			record(literal)
		}
	}
	for _, m := range beaconBindCallRe.FindAllStringSubmatchIndex(code, -1) {
		if identBefore(code, m[0]) || !qualifierOK(code, m[0], shadowed) {
			continue
		}
		if m[2] >= 0 {
			if name, ok := placeholderValue(code, m[2], m[3], literals); !ok || name != "sendBeacon" {
				continue
			}
		}
		if literal, ok := literalAfterFirstArg(code, m[4]+1, false, literals); ok {
			record(literal)
		} else if literal, ok := literalArg(code, m[1], literals); ok {
			record(literal)
		}
	}
	// Aliases: const n = navigator; n.sendBeacon(...)
	// const sb = navigator.sendBeacon; sb(...)
	// const {sendBeacon: sb} = navigator; sb(...)
	type alias struct {
		name string
		fn   bool // bound to the function itself
		def  int  // index just past the definition
	}
	var aliases []alias
	for _, m := range aliasRecvRe.FindAllStringSubmatchIndex(code, -1) {
		qualified := m[5] > m[4]
		if shadowed && !qualified {
			continue
		}
		name := code[m[2]:m[3]]
		if name == "navigator" {
			continue
		}
		fn := m[6] >= 0
		if fn && m[8] >= 0 {
			if member, ok := placeholderValue(code, m[8], m[9], literals); !ok || member != "sendBeacon" {
				continue
			}
		}
		aliases = append(aliases, alias{name, fn, m[1]})
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		qualified := m[5] > m[4]
		if shadowed && !qualified {
			continue
		}
		name := "sendBeacon"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		aliases = append(aliases, alias{name, true, m[1]})
	}
	for _, a := range aliases {
		type usePattern struct {
			re      *regexp.Regexp
			call    bool // .call/.apply spelling, group 1
			bracket bool // ['sendBeacon'] spelling, group 1
			bind    bool // .bind(thisArg)(url) spelling, group 1 = bind parens
		}
		name := regexp.QuoteMeta(a.name)
		var patterns []usePattern
		if a.fn {
			patterns = []usePattern{
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.)?\s*\(`), false, false, false},
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.)?\s*\.\s*(call|apply)\s*\(`), true, false, false},
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.)?\s*\.\s*bind\s*(\([^()]*\))\s*(?:\?\.)?\s*\(`), false, false, true},
			}
		} else {
			patterns = []usePattern{
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.\s*|\.\s*)sendBeacon\s*(?:\?\.)?\s*\(`), false, false, false},
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.\s*|\.\s*)sendBeacon\s*(?:\?\.)?\s*\.\s*(call|apply)\s*\(`), true, false, false},
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\]\s*(?:\?\.)?\s*\(`), false, true, false},
				{regexcache.MustCompile(`\b` + name + `\s*(?:\?\.\s*|\.\s*)sendBeacon\s*(?:\?\.)?\s*\.\s*bind\s*(\([^()]*\))\s*(?:\?\.)?\s*\(`), false, false, true},
			}
		}
		// Reassignments that replace the alias value.
		// ||= and ??= keep a truthy/non-nullish alias, so
		// only plain =, &&=, compound/update, destructuring
		// and for-of/in rebinding kill it.
		reassignRes := []*regexp.Regexp{
			regexcache.MustCompile(`\b` + name + `\s*(?:&&)?=`),
			regexcache.MustCompile(`(?:\[\s*` + name + `\s*\]|\{[^}]*:\s*` + name + `\s*\})\s*=`),
		}
		killRes := []*regexp.Regexp{
			regexcache.MustCompile(`\b` + name + `\s*(?:\+\+|--|[-+*/%&|^]=)`),
			regexcache.MustCompile(`(?:\+\+|--)\s*` + name + `\b`),
			regexcache.MustCompile(`\bfor\s*\(\s*` + name + `\s+(?:of|in)\b`),
		}
		reassignedBefore := func(useAt int) bool {
			region := code[a.def:useAt]
			for _, re := range reassignRes {
				for _, loc := range re.FindAllStringIndex(region, -1) {
					after := a.def + loc[1]
					if after < len(code) && (code[after] == '=' || code[after] == '>') {
						continue // comparison or arrow
					}
					return true
				}
			}
			for _, re := range killRes {
				if re.MatchString(region) {
					return true
				}
			}
			return false
		}
		for _, pattern := range patterns {
			for _, m := range pattern.re.FindAllStringSubmatchIndex(code, -1) {
				if m[0] < a.def {
					continue // use before definition
				}
				if pattern.bracket {
					if member, ok := placeholderValue(code, m[2], m[3], literals); !ok || member != "sendBeacon" {
						continue
					}
				}
				if reassignedBefore(m[0]) {
					continue
				}
				if pattern.bind {
					if literal, ok := literalAfterFirstArg(code, m[2]+1, false, literals); ok {
						record(literal)
					} else if literal, ok := literalArg(code, m[1], literals); ok {
						record(literal)
					}
				} else if pattern.call {
					if literal, ok := literalAfterFirstArg(code, m[1], code[m[2]:m[3]] == "apply", literals); ok {
						record(literal)
					}
				} else if literal, ok := literalArg(code, m[1], literals); ok {
					record(literal)
				}
			}
		}
	}
}

// literalAfterFirstArg reads the literal URL argument of
// a .call/.apply invocation: the second argument, or the
// first element of the apply array.
func literalAfterFirstArg(code string, pos int, apply bool, literals []jsLiteral) (string, bool) {
	depth := 0
	for i := pos; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return "", false
			}
			depth--
		case ',':
			if depth == 0 {
				next := skipSpace(code, i+1)
				if apply {
					if next >= len(code) || code[next] != '[' {
						return "", false
					}
					next++
				}
				return literalArg(code, next, literals)
			}
		}
	}
	return "", false
}

// targetKind classifies a literal target against the
// page origin. Categories only — the target itself is
// never recorded. "cross-origin" means a different host
// (a scheme-only difference is the downgrade shape);
// default ports are normalised away. Browser URL cleanup
// applies: leading C0/space trimmed, tab/LF/CR removed,
// backslashes read as slashes for special schemes.
func targetKind(page *url.URL, literal string) string {
	cleaned := strings.TrimFunc(literal, func(r rune) bool { return r <= ' ' })
	cleaned = perfReplacer1.
		Replace(cleaned)
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	lower := strings.ToLower(cleaned)
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return "script-scheme"
		}
	}
	if strings.HasPrefix(lower, "data:") {
		return "data-scheme"
	}
	ref, err := url.Parse(decodePercentHost(cleaned))
	if err != nil {
		return "unparseable"
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") &&
		!strings.EqualFold(ref.Scheme, "https") {
		return "other-scheme"
	}
	resolved := page.ResolveReference(ref)
	if strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") {
		return "http-downgrade"
	}
	if originHost(page) != originHost(resolved) {
		return "cross-origin"
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) {
		return "cross-origin"
	}
	return "same-origin"
}

// originHost is the canonical host: lower-cased, IP
// spellings folded (127.1, 0x7f000001 and 2130706433 are
// 127.0.0.1 to a browser), default port stripped even
// with leading zeros (:0443), other ports normalised.
// decodePercentHost percent-decodes the host part of an
// authority (browsers do; net/url rejects it), leaving
// userinfo and port untouched.
func decodePercentHost(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	rest := raw
	prefix := ""
	if schemeEnd >= 0 {
		prefix, rest = raw[:schemeEnd+3], raw[schemeEnd+3:]
	} else if strings.HasPrefix(raw, "//") {
		prefix, rest = "//", raw[2:]
	} else {
		return raw
	}
	authority := rest
	tail := ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	userinfo := ""
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, authority = authority[:i+1], authority[i+1:]
	}
	host, port := authority, ""
	if i := strings.LastIndex(authority, ":"); i >= 0 &&
		!strings.Contains(authority[i:], "]") {
		host, port = authority[:i], authority[i:]
	}
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	return prefix + userinfo + host + port + tail
}

func originHost(u *url.URL) string {
	host := strings.ToLower(foldHostName(u.Hostname()))
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff61:
			return '.'
		}
		return r
	}, host)
	host = strings.TrimSuffix(host, ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone is not part of the origin
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if canonical, ok := canonicalIPv4(host); ok {
		host = canonical
	}
	// Loopback spellings are one origin for inventory:
	// localhost, *.localhost, 127/8 and ::1.
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "::1" || strings.HasPrefix(host, "127.") {
		host = "localhost"
	}
	port := u.Port()
	if port == "" {
		return host
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return host + ":" + port
	}
	if (strings.EqualFold(u.Scheme, "https") && n == 443) ||
		(strings.EqualFold(u.Scheme, "http") && n == 80) {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(n))
}

// canonicalIPv4 parses WHATWG IPv4 spellings (1-4 parts,
// decimal/octal/hex) to dotted decimal.
func canonicalIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		var n uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
			n, err = strconv.ParseUint(part[2:], 16, 64)
			if part[2:] == "" {
				n, err = 0, nil
			}
		case len(part) > 1 && part[0] == '0':
			n, err = strconv.ParseUint(part, 8, 64)
		default:
			n, err = strconv.ParseUint(part, 10, 64)
		}
		if err != nil {
			return "", false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := last
	for i, n := range nums[:len(nums)-1] {
		addr += n << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		(addr>>24)&0xff, (addr>>16)&0xff, (addr>>8)&0xff, addr&0xff), true
}

// parseLiteral reads a JS string literal at or after i
// (skipping spaces), decoding escapes as JavaScript
// does. Only plain literals count: a template literal
// containing ${ is dynamic and rejected, as is any
// non-literal expression or unterminated literal.
// Returns the value and the index just past the closing
// quote.
func parseLiteral(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	value, dynamic, _, next := scanLiteral(s, i)
	if dynamic {
		return "", i, false
	}
	return value, next, true
}

// jsLiteral is one decoded string/template literal; the
// lexed code carries it as a \x01<index>\x02 placeholder.
type jsLiteral struct {
	value   string
	dynamic bool // template interpolation or unterminated
}

// lexJS blanks // and /* */ comments and HTML comments,
// replaces string/template literals with placeholders
// (decoded values in the returned table; template
// interpolations are lexed and appended so calls inside
// ${...} still inventory), skips regex literals, decodes
// unicode-escaped identifier characters, and folds
// unicode whitespace to a plain space. Code quoted in a
// comment, string or regex is therefore inert.
func lexJS(src string) (string, []jsLiteral) {
	var out strings.Builder
	var literals []jsLiteral
	lexJSIntoDepth(blankHTMLComments(src), &out, &literals, 0)
	return out.String(), literals
}

func blankHTMLComments(src string) string {
	b := []byte(src)
	for i := 0; i+4 <= len(b); {
		start := strings.Index(string(b[i:]), "<!--")
		if start < 0 {
			break
		}
		start += i
		stop := len(b)
		rest := string(b[start+4:])
		switch {
		case strings.HasPrefix(rest, ">"): // <!-->
			stop = start + 5
		case strings.HasPrefix(rest, "->"): // <!-- ->
			stop = start + 6
		default:
			if end := strings.Index(rest, "-->"); end >= 0 {
				stop = start + 4 + end + 3
			} else if end := strings.Index(rest, "--!>"); end >= 0 {
				stop = start + 4 + end + 4
			}
		}
		for j := start; j < stop; j++ {
			if b[j] != '\n' {
				b[j] = ' '
			}
		}
		i = stop
	}
	return string(b)
}

func lexJSIntoDepth(src string, out *strings.Builder, literals *[]jsLiteral, depth int) {
	prevSignificant := byte(0)
	lastWord := ""
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			out.WriteByte(' ')
		case c == '\'' || c == '"' || c == '`':
			value, dynamic, interpolations, next := scanLiteral(src, i)
			out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
			*literals = append(*literals, jsLiteral{value, dynamic})
			i = next
			prevSignificant = '"'
			lastWord = ""
			if depth <= 64 {
				for _, inner := range interpolations {
					out.WriteByte(';')
					lexJSIntoDepth(inner, out, literals, depth+1)
					out.WriteByte(';')
				}
			}
		case c == '/' && regexAllowed(prevSignificant, lastWord):
			i = scanRegex(src, i)
			out.WriteByte('0')
			prevSignificant = '0'
			lastWord = ""
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				out.WriteString(decoded)
				if r, _ := utf8.DecodeRuneInString(decoded); unicode.IsLetter(r) || r == '$' || r == '_' {
					prevSignificant = 'a'
					lastWord = appendWord(lastWord, decoded)
				} else {
					prevSignificant = ' '
					lastWord = ""
				}
				i = next
			} else {
				out.WriteByte(' ')
				i += 2
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(src[i:])
			if unicode.IsSpace(r) {
				out.WriteByte(' ')
			} else {
				out.WriteString(src[i : i+size])
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					prevSignificant = 'a'
					lastWord = appendWord(lastWord, string(r))
				} else {
					prevSignificant = ' '
					lastWord = ""
				}
			}
			i += size
		default:
			out.WriteByte(c)
			switch {
			case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			case isIdentByte(c):
				prevSignificant = 'a'
				lastWord = appendWord(lastWord, string(c))
			default:
				prevSignificant = c
				lastWord = ""
			}
			i++
		}
	}
}

// appendWord tracks the current identifier for regex
// disambiguation, capped so a huge identifier run in a
// recorded body cannot make lexing quadratic.
func appendWord(word, add string) string {
	if len(word) > 16 {
		return word
	}
	return word + add
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '$' || c == '_'
}

func regexAllowed(prev byte, lastWord string) bool {
	switch lastWord {
	case "return", "typeof", "case", "delete", "void", "in",
		"of", "instanceof", "new", "throw", "yield", "await",
		"else", "do":
		return true
	}
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{',
		';', '+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	return false
}

// scanRegex returns the index just past a regex literal
// starting at src[i] ('/'), honouring escapes and classes.
func scanRegex(src string, i int) int {
	inClass := false
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				j++
				for j < len(src) && isIdentByte(src[j]) {
					j++ // flags
				}
				return j
			}
		case '\n':
			return j
		}
	}
	return len(src)
}

// scanLiteral decodes the string/template literal at
// src[i]. Template interpolations are returned as raw
// code snippets; dynamic reports interpolation or an
// unterminated literal.
func scanLiteral(src string, i int) (string, bool, []string, int) {
	return scanLiteralDepth(src, i, 0)
}

// scanLiteralDepth bounds template-interpolation
// recursion: past the cap the literal is dynamic and
// scanned shallowly, so deeply nested templates in a
// recorded body cannot make lexing quadratic.
func scanLiteralDepth(src string, i, depth int) (string, bool, []string, int) {
	quote := src[i]
	var value strings.Builder
	var interpolations []string
	dynamic := false
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == quote {
			return value.String(), dynamic, interpolations, j + 1
		}
		if c == '\n' && quote != '`' {
			return value.String(), true, interpolations, j
		}
		if quote == '`' && c == '$' && j+1 < len(src) && src[j+1] == '{' {
			dynamic = true
			inner, next := scanInterpolationDepth(src, j+2, depth)
			interpolations = append(interpolations, inner)
			j = next
			continue
		}
		if c == '\\' && j+1 < len(src) {
			decoded, next := decodeEscape(src, j)
			value.WriteString(decoded)
			j = next
			continue
		}
		value.WriteByte(c)
		j++
	}
	return value.String(), true, interpolations, j
}

// scanInterpolation returns the code inside a ${...}
// starting just after the brace, and the index past the
// matching close brace.
func scanInterpolationDepth(src string, i, nest int) (string, int) {
	depth := 1
	for j := i; j < len(src); j++ {
		switch src[j] {
		case '\'', '"', '`':
			if nest > 64 {
				continue // shallow past the cap
			}
			_, _, _, next := scanLiteralDepth(src, j, nest+1)
			j = next - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[i:j], j + 1
			}
		}
	}
	return src[i:], len(src)
}

// decodeEscape decodes the escape at src[i] (a backslash)
// as JavaScript does: \xHH, \uHHHH, \u{...} (with
// surrogate pairs), legacy octal, line continuations.
func decodeEscape(src string, i int) (string, int) {
	if i+1 >= len(src) {
		return "", len(src)
	}
	c := src[i+1]
	switch c {
	case 'n':
		return "\n", i + 2
	case 't':
		return "\t", i + 2
	case 'r':
		return "\r", i + 2
	case 'b':
		return "\b", i + 2
	case 'f':
		return "\f", i + 2
	case 'v':
		return "\v", i + 2
	case '\n':
		return "", i + 2
	case '\r':
		if i+2 < len(src) && src[i+2] == '\n' {
			return "", i + 3
		}
		return "", i + 2
	case 'x':
		if i+3 < len(src) {
			if n, err := strconv.ParseInt(src[i+2:i+4], 16, 32); err == nil {
				return string(rune(n)), i + 4
			}
		}
	case 'u':
		if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
			return decoded, next
		}
	case '0', '1', '2', '3', '4', '5', '6', '7':
		end := i + 1
		for end < len(src) && end < i+4 && src[end] >= '0' && src[end] <= '7' {
			end++
		}
		if n, err := strconv.ParseInt(src[i+1:end], 8, 32); err == nil {
			return string(rune(n)), end
		}
	}
	return string(c), i + 2
}

func decodeUnicodeEscape(src string, i int) (string, int, bool) {
	// src[i] is the backslash, src[i+1] is 'u'.
	if i+2 < len(src) && src[i+2] == '{' {
		end := strings.IndexByte(src[i:], '}')
		if end > 0 {
			if n, err := strconv.ParseInt(src[i+3:i+end], 16, 32); err == nil &&
				n >= 0 && n <= 0x10FFFF {
				return string(rune(n)), i + end + 1, true
			}
		}
		return "", i, false
	}
	if i+5 < len(src) {
		n, err := strconv.ParseInt(src[i+2:i+6], 16, 32)
		if err != nil {
			return "", i, false
		}
		next := i + 6
		if n >= 0xD800 && n <= 0xDBFF && next+5 < len(src) &&
			src[next] == '\\' && src[next+1] == 'u' {
			if lo, err := strconv.ParseInt(src[next+2:next+6], 16, 32); err == nil &&
				lo >= 0xDC00 && lo <= 0xDFFF {
				return string(rune(0x10000 + (n-0xD800)*0x400 + (lo - 0xDC00))), next + 6, true
			}
		}
		return string(rune(n)), next, true
	}
	return "", i, false
}

// literalArg reads a statically-known string argument at
// pos in lexed code: a placeholder, a parenthesised
// literal, or a concatenation of literals. Anything glued
// to a dynamic part is rejected.
func literalArg(code string, pos int, literals []jsLiteral) (string, bool) {
	value, next, ok := literalExpr(code, pos, literals)
	if !ok {
		return "", false
	}
	next = skipSpace(code, next)
	if next < len(code) && code[next] != ',' && code[next] != ')' && code[next] != ']' {
		return "", false
	}
	return value, true
}

func literalExpr(code string, pos int, literals []jsLiteral) (string, int, bool) {
	value, next, ok := literalPrimary(code, pos, literals)
	if !ok {
		return "", pos, false
	}
	for {
		plus := skipSpace(code, next)
		if plus >= len(code) || code[plus] != '+' {
			return value, next, true
		}
		right, after, ok := literalPrimary(code, plus+1, literals)
		if !ok {
			return "", pos, false
		}
		value += right
		next = after
	}
}

func literalPrimary(code string, pos int, literals []jsLiteral) (string, int, bool) {
	pos = skipSpace(code, pos)
	if pos >= len(code) {
		return "", pos, false
	}
	if code[pos] == '(' {
		value, next, ok := literalExpr(code, pos+1, literals)
		if !ok {
			return "", pos, false
		}
		next = skipSpace(code, next)
		if next >= len(code) || code[next] != ')' {
			return "", pos, false
		}
		return value, next + 1, true
	}
	if code[pos] != '\x01' {
		return "", pos, false
	}
	end := strings.IndexByte(code[pos:], '\x02')
	if end < 0 {
		return "", pos, false
	}
	idx, err := strconv.Atoi(code[pos+1 : pos+end])
	if err != nil || idx < 0 || idx >= len(literals) || literals[idx].dynamic {
		return "", pos, false
	}
	return literals[idx].value, pos + end + 1, true
}

func skipSpace(code string, pos int) int {
	for pos < len(code) && (code[pos] == ' ' || code[pos] == '\t' ||
		code[pos] == '\n' || code[pos] == '\r' || code[pos] == '\f' ||
		code[pos] == '\v') {
		pos++
	}
	return pos
}

// placeholderValue resolves a bracket-notation capture.
func placeholderValue(code string, start, end int, literals []jsLiteral) (string, bool) {
	if start < 0 {
		return "", false
	}
	idx, err := strconv.Atoi(code[start:end])
	if err != nil || idx < 0 || idx >= len(literals) || literals[idx].dynamic {
		return "", false
	}
	return literals[idx].value, true
}

// identBefore reports whether the match at pos is glued
// to a preceding identifier character or '$'.
func identBefore(code string, pos int) bool {
	if pos == 0 {
		return false
	}
	c := code[pos-1]
	if c >= 0x80 {
		r, _ := utf8.DecodeLastRuneInString(code[:pos])
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return isIdentByte(c)
}

func prevNonSpace(code string, pos int) byte {
	for pos > 0 {
		pos--
		if code[pos] != ' ' && code[pos] != '\t' && code[pos] != '\n' &&
			code[pos] != '\r' {
			return code[pos]
		}
	}
	return 0
}

// maxCallScan bounds one call's argument window.
const maxCallScan = 2000

// callWindow returns the text inside the parentheses that
// open at openIdx, respecting string literals and nesting,
// capped at maxCallScan bytes.
func callWindow(s string, openIdx int) string {
	depth := 0
	i := openIdx
	for i < len(s) && i-openIdx <= maxCallScan {
		c := s[i]
		switch c {
		case '\'', '"', '`':
			_, end, ok := parseLiteral(s, i)
			if !ok {
				// Dynamic template or broken string:
				// step over the quote and keep scanning.
				i++
				continue
			}
			i = end
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i]
			}
		}
		i++
	}
	end := openIdx + 1 + maxCallScan
	if end > len(s) {
		end = len(s)
	}
	if openIdx+1 > end {
		return ""
	}
	return s[openIdx+1 : end]
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

func templateOf(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r == 0x85 ||
				r == 0x2028 || r == 0x2029 ||
				r >= 0x200b && r <= 0x200f || r == 0xfeff ||
				r >= 0x202a && r <= 0x202e {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, reviewSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
