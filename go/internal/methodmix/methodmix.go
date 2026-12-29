// Package methodmix is the HTTP verb-mix inventory over
// recorded traffic: the fourth extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-d.md
// §2).
//
// HTTP verb tampering exploits authorisation scoped to
// specific verbs: Apache <Limit GET POST>, Tomcat
// <http-method> constraints and per-method route guards all
// enumerate the verbs they protect, and verbs not enumerated
// bypass entirely. HEAD is the classic case — the handler
// runs like GET, middleware sometimes short-circuits auth
// on it, and frameworks auto-map it onto GET routes.
// OPTIONS and TRACE are the forgotten legacy verbs.
// Resource-based authorisation regardless of verb is the
// fix; per-method auth is a whitelist with guaranteed gaps.
//
// This module inventories, per endpoint template, the
// methods the recordings actually used and their outcomes,
// separating standard methods (GET, POST, PUT, PATCH,
// DELETE) from unusual ones (HEAD, OPTIONS, TRACE,
// CONNECT, and anything non-standard). The signal is
// asymmetry: an unusual method succeeded on a template
// where a standard method was refused — the verb-scoped
// check shape, measurable offline.
//
// Verdicts per template with an unusual method observed:
//   - verb_asymmetry: an unusual method succeeded while a
//     standard method was refused (401/403/404) on the same
//     template.
//   - unusual_method_open: an unusual method succeeded with
//     no standard-method refusal recorded.
//   - unusual_method_refused: unusual methods observed but
//     never succeeded — the guarded shape.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis/
// tenantid/redirect/enumeration/errorleak rule. HEAD
// succeeding where GET succeeds is correct HTTP; the
// asymmetry only matters when the refused standard method
// and the open unusual method reach the same handler,
// which recordings cannot prove. Confirmation needs a
// verb sweep against the live route (Week 3 traffic,
// stopped by the user) and the Week 4 oracle checking the
// effect.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package methodmix

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	// versionRe is route structure (v2, v2.0, v10.3.1),
	// never an object ID: folding it merged distinct
	// API versions into one template and fabricated
	// verb asymmetry across them (Lane AA, 2026-12-23).
	versionRe = regexp.MustCompile(`(?i)^v\d+(?:\.\d+)*$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictAsymmetry = "verb_asymmetry"
	VerdictOpen      = "unusual_method_open"
	VerdictRefused   = "unusual_method_refused"
)

var standardMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// decodeSegmentKeepingEncodedSeparators percent-decodes
// one escaped segment except %2F/%5C/%3B, which stay in
// their encoded spelling so the segment can never merge
// with the literal-separator route.
func decodeSegmentKeepingEncodedSeparators(seg string) string {
	protected := seg
	for code, mark := range map[string]string{
		"%2f": "\x01", "%5c": "\x02", "%3b": "\x03",
	} {
		for {
			i := strings.Index(strings.ToLower(protected), code)
			if i < 0 {
				break
			}
			protected = protected[:i] + mark + protected[i+3:]
		}
	}
	decoded, err := url.PathUnescape(protected)
	if err != nil {
		decoded = protected
	}
	return strings.NewReplacer(
		"\x01", "%2F", "\x02", "%5C", "\x03", "%3B",
	).Replace(decoded)
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func templateOf(rawURL string) string {
	// A literal backslash is the same route browsers and
	// frameworks normalise to slashes (review 2026-12-28);
	// an encoded %5C is not (review 2026-12-29).
	parsed, err := url.Parse(strings.ReplaceAll(rawURL, `\`, "/"))
	if err != nil {
		return ""
	}
	segments := []string{}
	// Split the escaped path (review 2026-12-29): Go's
	// decoded Path turns %2F into a real segment boundary
	// and %3B into a matrix-parameter cut, merging routes
	// a server that keeps them encoded treats as distinct.
	// Encoded separators stay inside their segment, marked
	// so they never render as the literal route.
	escaped := parsed.EscapedPath()
	for _, seg := range strings.Split(escaped, "/") {
		seg = decodeSegmentKeepingEncodedSeparators(seg)
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		// Matrix parameters (;jsessionid=...) never
		// belong in a template.
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControl(reviewFoldString(seg))
		if seg == "" {
			continue
		}
		segments = append(segments, renderSegment(seg))
	}
	return "/" + strings.Join(segments, "/")
}

// renderSegment renders one template segment: ID-shaped
// segments fold to {id}, secret-shaped segments (a
// credential stuffed into the path, e.g. sk-live-…)
// redact — FoldPathSegment alone let the sk-live shape
// through verbatim (Lane AA hand-built Detail leak) —
// and the rest go through the central fold.
func renderSegment(seg string) string {
	if versionRe.MatchString(seg) {
		// Route structure, case-folded: /V2.0/ and
		// /v2.0/ are one surface (review 2026-12-23).
		return strings.ToLower(seg)
	}
	if isIDShaped(seg) || shortIDSegment(seg) {
		return "{id}"
	}
	if secretShapedMethod(seg) {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// validMethodToken reports whether method is a plausible
// HTTP method token (RFC 9110 tchar, bounded length).
func validMethodToken(method string) bool {
	if len(method) == 0 || len(method) > 64 {
		return false
	}
	for _, r := range method {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

// effectivePort is the explicit port (leading zeros folded)
// or the scheme default.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if trimmed := strings.TrimLeft(p, "0"); trimmed != "" {
			return trimmed
		}
		return "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// canonicalHost pools IP spellings of one host for
// origin grouping: loopback spellings (localhost,
// *.localhost, 127.0.0.0/8, ::1 and inet_aton forms such
// as 2130706433 or 0177.0.0.1) are one origin, matching
// the methodoverride inventory — splitting them hid verb
// asymmetry across spellings of the same surface
// (review 2026-12-28, second pass). Non-loopback IPs
// render canonically; names pass through.
func canonicalHost(host string) string {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "localhost"
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	if n, ok := parseAtonIPv4(host); ok {
		ip := net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	return host
}

// parseAtonIPv4 parses inet_aton IPv4 spellings (1-4
// parts, decimal/octal/hex) to a 32-bit address.
func parseAtonIPv4(s string) (uint32, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		v, err := strconv.ParseUint(part, 0, 32)
		if err != nil {
			// ParseUint base 0 rejects leading-zero
			// decimal with 8/9; some stacks still read
			// plain digits as decimal.
			v, err = strconv.ParseUint(part, 10, 32)
			if err != nil {
				return 0, false
			}
		}
		vals[i] = v
	}
	last := vals[len(vals)-1]
	remaining := 4 - (len(vals) - 1)
	if last >= 1<<(8*remaining) {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(last)
	return addr, true
}

func stripControl(s string) string {
	// Unicode line/paragraph separators and format
	// characters (bidi overrides, zero-width) forge
	// report lines and spoof reading order exactly
	// like C0 controls (review 2026-12-23).
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return -1
		}
		return r
	}, s)
}

// shortIDSegment: cust_42, abc123, 42.json — short
// identifier values the central opaque rule (8+)
// misses. A single trailing digit is route structure,
// not an ID (review 2026-12-23, same shape as the
// version fix): oauth2, phase1 and v2beta folded to
// {id} merged distinct routes into one template and
// fabricated verb asymmetry across them. Two or more
// digits, or a separator-bearing single digit
// (cust_1), still fold.
func shortIDSegment(seg string) bool {
	if versionRe.MatchString(seg) {
		return false
	}
	// Common multi-digit route words are structure, not
	// IDs (review 2026-12-29): sha256/base64 folded to
	// {id} and merged distinct routes.
	switch strings.ToLower(seg) {
	case "md5", "sha1", "sha224", "sha256", "sha384",
		"sha512", "base32", "base64", "oauth2", "http11",
		"http2", "utf8", "utf16", "ipv4", "ipv6":
		return false
	}
	hasLetter := false
	digits := 0
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if digits == 0 || !hasLetter {
		return false
	}
	if strings.ContainsAny(seg, "_.") {
		return true
	}
	return digits >= 2 && len(seg) >= 5
}

// MethodStat is one method's outcome record on a template.
type MethodStat struct {
	Method    string
	Hits      int
	Successes int
	Refusals  int
	Unusual   bool
}

// Entry is one template's verb-mix record. Only templates
// where an unusual method was observed are reported.
type Entry struct {
	Template string
	Methods  []MethodStat
	Verdict  string
}

// secretMethodPrefixes are credential shapes that must
// never print as a "method", however they were recorded.
// A token-shaped method is a credential stuffed into the
// field, not a verb (Lane AA, 2026-12-23: a valid token
// spelling such as SK-LIVE-… passed validMethodToken and
// printed verbatim, unlike the sibling inventories).
var secretMethodPrefixes = []string{
	"sk-", "sk_live", "sk_test", "rk_live", "rk_test",
	"pk_live", "pk_test", "whsec_", "ghp_", "gho_",
	"ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
	"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
	"xapp-", "npm_", "pypi-", "shpat_", "hf_",
	"dckr_pat_", "hvs.", "ya29.", "bearer",
}

// normaliseSecretCandidate folds spellings that render
// or decode as the plain credential before the prefix
// check (review 2026-12-23): percent-encoding (bounded
// passes), fullwidth letters, and zero-width/format
// splices. A double-encoded or fullwidth secret
// segment printed verbatim before, because neither
// the prefix list nor the token-shape rule saw it.
func normaliseSecretCandidate(s string) string {
	for pass := 0; pass < 3; pass++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	return strings.ToLower(s)
}

func secretShapedMethod(method string) bool {
	lowered := normaliseSecretCandidate(method)
	for _, prefix := range secretMethodPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	// Cloud key IDs are prefix-shaped, but only at
	// credential length — a short verb merely starting
	// with the same letters is still a verb.
	for _, prefix := range []string{"akia", "asia", "aiza", "abia", "acca"} {
		if strings.HasPrefix(lowered, prefix) && len(method) >= 16 {
			return true
		}
	}
	return models.IsTokenPathSegment(method) ||
		models.IsTokenPathSegment(lowered)
}

// secretShapedVerb is secretShapedMethod plus verb
// shape: no real HTTP verb carries a digit or an
// underscore at credential length, so a long
// digit/underscore-bearing "method" is a stuffed
// credential, not a verb (review 2026-12-23). Path
// segments keep the narrower rule — oauth2_authorize
// is route structure. A bare auth word is likewise
// not a verb: "TOKEN <secret>" recorded with a space
// inventoried TOKEN as an unusual method.
func secretShapedVerb(method string) bool {
	if secretShapedMethod(method) {
		return true
	}
	switch strings.ToUpper(method) {
	case "TOKEN", "AUTH", "SESSION", "COOKIE", "JWT", "BASIC":
		return true
	}
	if len(method) >= 12 && strings.ContainsAny(method, "0123456789_") {
		return true
	}
	return false
}

// displayMethod renders a method for Detail: a malformed
// or secret-shaped value (a hand-built entry can carry
// anything, including newlines) redacts instead of
// printing. Real custom verbs (PROPFIND, M-SEARCH) pass.
func displayMethod(method string) string {
	if strings.ContainsFunc(method, func(r rune) bool {
		return r >= 0xff01 && r <= 0xff5e
	}) {
		return "{redacted}"
	}
	method = strings.ToUpper(reviewFoldString(method))
	if !validMethodToken(method) || secretShapedVerb(method) {
		return "{redacted}"
	}
	return method
}

// scrubTemplate applies templateOf's segment cleaning to
// a hand-built template before Detail renders it, so a
// secret segment or control character cannot ride into
// a report through a hand-built Entry.
func scrubTemplate(template string) string {
	segments := []string{}
	for _, seg := range strings.Split(
		strings.ReplaceAll(template, `\`, "/"), "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControl(reviewFoldString(seg))
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, renderSegment(seg))
	}
	return "/" + strings.Join(segments, "/")
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	template := scrubTemplate(e.Template)
	unusual := []string{}
	seen := make(map[string]bool)
	for _, m := range e.Methods {
		if m.Unusual && m.Successes > 0 {
			shown := displayMethod(m.Method)
			if !seen[shown] {
				seen[shown] = true
				unusual = append(unusual, shown)
			}
		}
	}
	standardRefused, unusualSeen := false, false
	for _, m := range e.Methods {
		if m.Unusual {
			unusualSeen = true
		} else if m.Refusals > 0 {
			standardRefused = true
		}
	}
	// Evidence guards (lane AC): each sentence must match
	// the method evidence, not only the verdict label.
	switch {
	case e.Verdict == VerdictAsymmetry && standardRefused:
		if len(unusual) == 0 {
			// A hand-built entry claiming asymmetry
			// with no unusual success recorded must
			// not print the served-method sentence
			// with an empty list (review 2026-12-23).
			return fmt.Sprintf("%s verb mix could not be judged from the recording", template)
		}
		return fmt.Sprintf("%s refused a standard method but served unusual method(s) %s — the verb-scoped authorisation shape; a live verb sweep must confirm both reach the same handler", template, strings.Join(unusual, ", "))
	case e.Verdict == VerdictOpen && !standardRefused:
		if len(unusual) == 0 {
			return fmt.Sprintf("%s verb mix could not be judged from the recording", template)
		}
		return fmt.Sprintf("%s served unusual method(s) %s with no standard-method refusal recorded", template, strings.Join(unusual, ", "))
	case e.Verdict == VerdictRefused && unusualSeen && len(unusual) == 0:
		return fmt.Sprintf("%s saw unusual methods but none succeeded — the guarded shape", template)
	default:
		return fmt.Sprintf("%s verb mix could not be judged from the recording", template)
	}
}

// Analyze inventories verb mix per template over the
// recordings, in verdict-severity order, then template
// order. Templates with only standard methods are omitted.
func Analyze(exchanges []models.Exchange) []Entry {
	templates := map[string]map[string]*MethodStat{}
	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		if template == "" {
			continue
		}
		fields := strings.Fields(ex.Method)
		if len(fields) == 0 {
			continue
		}
		if strings.ContainsFunc(fields[0], func(r rune) bool {
			return r >= 0xff01 && r <= 0xff5e
		}) {
			continue // fullwidth verb stays malformed (wave 28 pin)
		}
		method := strings.ToUpper(reviewFoldString(fields[0]))
		if !validMethodToken(method) || secretShapedVerb(method) {
			// Not an HTTP method token (or absurdly long,
			// or a credential stuffed into the field):
			// whatever was recorded must not be
			// inventoried or printed as a verb.
			continue
		}
		// Group per origin: same path on two hosts, schemes
		// or ports is two surfaces, never one asymmetry. An
		// explicit default port and a trailing dot are the
		// same origin.
		origin := ""
		if parsed, err := url.Parse(ex.URL); err == nil {
			origin = strings.ToLower(parsed.Scheme) + "://" +
				canonicalHost(reviewHost(parsed.Hostname())) +
				":" + effectivePort(parsed)
		}
		groupKey := origin + "\x00" + template
		byMethod, ok := templates[groupKey]
		if !ok {
			byMethod = map[string]*MethodStat{}
			templates[groupKey] = byMethod
		}
		stat, ok := byMethod[method]
		if !ok {
			stat = &MethodStat{Method: method, Unusual: !standardMethods[method]}
			byMethod[method] = stat
		}
		stat.Hits++
		if ex.Status >= 200 && ex.Status < 300 {
			stat.Successes++
		}
		if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
			stat.Refusals++
		}
	}
	out := []Entry{}
	for groupKey, byMethod := range templates {
		_, template, _ := strings.Cut(groupKey, "\x00")
		entry := Entry{Template: template}
		unusualSeen, unusualOpen, standardRefused := false, false, false
		for _, stat := range byMethod {
			entry.Methods = append(entry.Methods, *stat)
			if stat.Unusual {
				unusualSeen = true
				if stat.Successes > 0 {
					unusualOpen = true
				}
			} else if stat.Refusals > 0 {
				standardRefused = true
			}
		}
		if !unusualSeen {
			continue
		}
		sort.Slice(entry.Methods, func(i, j int) bool {
			return entry.Methods[i].Method < entry.Methods[j].Method
		})
		switch {
		case unusualOpen && standardRefused:
			entry.Verdict = VerdictAsymmetry
		case unusualOpen:
			entry.Verdict = VerdictOpen
		default:
			entry.Verdict = VerdictRefused
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictAsymmetry: 0, VerdictOpen: 1, VerdictRefused: 2}
	// Entries from different origins can share verdict and
	// template; the method signature breaks the tie so map
	// iteration order never leaks into the output.
	signature := func(e Entry) string {
		parts := make([]string, len(e.Methods))
		for i, m := range e.Methods {
			parts[i] = fmt.Sprintf("%s/%d/%d/%d", m.Method, m.Hits, m.Successes, m.Refusals)
		}
		return strings.Join(parts, ",")
	}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return signature(out[i]) < signature(out[j])
	})
	return out
}
