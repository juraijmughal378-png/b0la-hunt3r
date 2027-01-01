// Package methodoverride is the HTTP method-override
// tunnelling inventory over recorded traffic: a GET or
// POST carrying an override that asks the framework to
// treat it as PUT, PATCH or DELETE.
//
// Method override exists for clients that cannot send
// mutating verbs, but it breaks every control that
// authorises by verb: middleware that allows "safe" GETs
// through, WAF rules keyed on DELETE, CSRF exemptions for
// read-only routes. If the framework honours the override
// after those controls ran, the mutating operation rides
// a verb nobody checked.
//
// Carriers judged here:
//
//   - _method parameter (query string, form field,
//     JSON field, multipart field or XML element; the
//     body kind comes from the recorded content-type
//     when one was captured, else from the body shape):
//     the target verb is recorded in the
//     URL/body, so it is judged directly. A mutating
//     target (PUT/PATCH/DELETE/LINK/UNLINK/PURGE, or POST
//     through a safe verb) tunnelled through GET or POST
//     and served 2xx
//     is the loud shape; a safe
//     target is inventoried quiet.
//   - override headers (X-HTTP-Method-Override,
//     X-Method-Override, X-HTTP-Method): header values
//     are presence-only in recordings, so the target verb
//     is unreadable and the verdict is structural. An
//     override header on a served GET/HEAD/OPTIONS is loud — a
//     safe verb carrying any override is the bypass
//     shape whatever the target was. On POST it is the
//     common REST-tunnelling shape, inventoried quiet.
//
// Verdicts, per (method, template, verdict):
//   - methodoverride_mutating_tunnel (loud): _method
//     naming a mutating verb on a GET/POST, served 2xx.
//   - methodoverride_header_on_safe (loud): override
//     header on a served GET/HEAD/OPTIONS.
//   - methodoverride_header_on_post (quiet): override
//     header on a served POST.
//   - methodoverride_safe_tunnel (quiet): _method naming
//     a safe verb, served.
//   - methodoverride_refused (quiet): an override shape
//     refused 4xx — the edge or framework rejecting the
//     tunnel, inventoried quiet.
//
// Limits, stated plainly: without header capture the
// header shape is invisible (no unjudgeable verdict is
// emitted — every headerless GET would flood triage);
// a served tunnel does not prove the framework honoured
// the override rather than ignoring it, which is exactly
// why this is a signal, not a finding. Confirmation is a
// live, authorised probe and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated. Carrier and
// target-verb names only are recorded.
package methodoverride

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictMutatingTunnel = "methodoverride_mutating_tunnel"
	VerdictHeaderOnSafe   = "methodoverride_header_on_safe"
	VerdictHeaderOnPost   = "methodoverride_header_on_post"
	VerdictSafeTunnel     = "methodoverride_safe_tunnel"
	VerdictRefused        = "methodoverride_refused"
)

var overrideHeaders = []string{
	"x-http-method-override",
	"x-method-override",
	"x-http-method",
	// Legacy middleware spellings (panel review
	// 2026-12-12): some stacks switch verbs on these.
	"x-original-http-method",
	"x-forwarded-method",
	// Bare spellings (wave-7 review; replay already
	// gates these in identity material).
	"method-override",
	"http-method-override",
	"x-override-method",
	"override-method",
	// Spellings the replay engine, stateverify and bfla
	// already honour as override headers
	// (review 2026-12-28, second pass).
	"x-original-method",
	"x-method",
	// Bare spelling of the same carrier (2026-12-29
	// lane K).
	"http-method",
}

var mutatingVerbs = map[string]bool{
	"PUT": true, "PATCH": true, "DELETE": true,
	// Rack's MethodOverride also honours LINK and
	// UNLINK, and PURGE is the cache-eviction verb
	// sibling inventories already treat as mutating;
	// a tunnel naming one was invisible because the
	// value was not a recognised verb at all
	// (lane D 2027-01-01).
	"LINK": true, "UNLINK": true, "PURGE": true,
}

var safeVerbs = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true,
	// QUERY (RFC 10008) is safe/read-judged, as sibling
	// packages already treat it (lane D 2027-01-01).
	"QUERY": true,
}

// Entry is one (method, template, verdict) inventory row.
// Carriers names where the override rode; Targets names
// the override verbs read from _method values.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Carriers   []string
	Targets    []string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	// Scrub every rendered field so a hand-built entry
	// cannot leak a secret-shaped method, template
	// segment or identity (2026-12-19 hardening).
	method := displayMethod(normalizeMethod(e.Method))
	template := scrubTemplate(e.Template)
	// Hand-built entries cannot inflate Detail with
	// duplicates or negative hits (wave-7 review).
	identities := make([]string, 0, len(e.Identities))
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		if d := displayLabel(normalizeLabel(id)); !seenID[d] {
			seenID[d] = true
			identities = append(identities, d)
		}
	}
	carriers := make([]string, 0, len(e.Carriers))
	for _, c := range e.Carriers {
		if (c == "_method" || containsString(overrideHeaders, c)) &&
			!containsString(carriers, c) {
			carriers = append(carriers, c)
		}
	}
	targets := make([]string, 0, len(e.Targets))
	for _, target := range e.Targets {
		if isVerb(target) && !containsString(targets, target) {
			targets = append(targets, target)
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	// The carrier actually recorded, not always _method:
	// a header-carried tunnel was described as riding
	// _method (lane D 2027-01-01).
	carrier := "_method"
	if len(carriers) > 0 {
		carrier = strings.Join(carriers, ", ")
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictMutatingTunnel:
		return fmt.Sprintf("%s %s tunnelled a mutating verb (%s) through %s and was served (%s) — signal only: verb-keyed authorisation, WAF and CSRF controls may have judged the outer verb, not the tunnelled one; fix if confirmed: disable method override, or authorise on the effective verb after override resolution",
			method, template, strings.Join(targets, ", "), carrier, seen)
	case VerdictHeaderOnSafe:
		return fmt.Sprintf("%s %s carried a method-override header (%s) on a safe verb and was served (%s) — signal only: the target verb is not recorded, but any override on a safe verb is the bypass shape; fix if confirmed: ignore override headers on safe verbs and authorise on the effective verb",
			method, template, strings.Join(carriers, ", "), seen)
	case VerdictHeaderOnPost:
		return fmt.Sprintf("%s %s carried a method-override header (%s) on POST and was served (%s) — common REST tunnelling, inventoried quiet; confirm authorisation judges the effective verb",
			method, template, strings.Join(carriers, ", "), seen)
	case VerdictSafeTunnel:
		return fmt.Sprintf("%s %s tunnelled a safe verb (%s) through %s and was served (%s) — inventoried quiet",
			method, template, strings.Join(targets, ", "), carrier, seen)
	case VerdictRefused:
		return fmt.Sprintf("%s %s refused a method-override shape (%s) — tunnel rejected, inventoried quiet",
			method, template, seen)
	default:
		// An unknown verdict is not a refusal; saying so
		// would invent a guarded shape (Lane AA).
		return fmt.Sprintf("%s %s method-override shape could not be judged from the recording (%s)",
			method, template, seen)
	}
}

func joinStatuses(statuses []int) string {
	seen := map[int]bool{}
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		parts = append(parts, fmt.Sprintf("%d", s))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories method-override tunnelling in
// recorded traffic, loud verdicts first, then method,
// template and verdict for a stable order.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]string // full key -> display
		statuses   map[int]bool
		carriers   map[string]bool
		targets    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, verdict string, loud bool, carriers, targets []string) {
		method := normalizeMethod(ex.Method)
		template := templateOf(ex.URL)
		// Origin-scoped: the same path on two hosts is
		// different surface and must not merge hits or
		// identities (2026-12-19 hardening).
		origin := canonicalOrigin(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: displayMethod(method), Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]string{},
				statuses:   map[int]bool{},
				carriers:   map[string]bool{},
				targets:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		labelKey := normalizeLabel(ex.IdentityLabel)
		g.identities[labelKey] = displayLabel(labelKey)
		g.statuses[ex.Status] = true
		for _, c := range carriers {
			g.carriers[c] = true
		}
		for _, t := range targets {
			g.targets[t] = true
		}
	}

	for _, ex := range exchanges {
		method := normalizeMethod(ex.Method)
		served := ex.Status >= 200 && ex.Status < 300
		refused := ex.Status >= 400 && ex.Status < 500
		targets := methodParamTargets(ex)
		headers := overrideHeaderNames(ex)
		headerTargets := overrideHeaderTargets(ex)

		mutating := []string{}
		safe := []string{}
		for _, t := range targets {
			switch {
			case mutatingVerbs[t]:
				mutating = append(mutating, t)
			case t == "POST" && (method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "QUERY"):
				// POST is not a safe verb: tunnelling it
				// through GET/HEAD rides past the same
				// safe-verb controls DELETE does.
				mutating = append(mutating, t)
			case safeVerbs[t]:
				safe = append(safe, t)
			}
		}

		mutatingHeader := []string{}
		for _, t := range headerTargets {
			if mutatingVerbs[t] ||
				t == "POST" && (method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "QUERY") {
				mutatingHeader = append(mutatingHeader, t)
			}
		}
		// Every recorded override-header copy naming a
		// known safe verb: the target is known and safe,
		// so the loud presence shape must not fire. Any
		// unrecorded or non-verb copy keeps it loud
		// (lane D 2027-01-01).
		headerAllSafe := overrideHeadersAllSafe(ex)

		switch {
		case served && len(mutating) > 0 && (method == "GET" || method == "POST" || method == "HEAD" || method == "OPTIONS" || method == "QUERY"):
			add(ex, VerdictMutatingTunnel, true, []string{"_method"}, mutating)
		case served && len(mutatingHeader) > 0 && (method == "GET" || method == "POST" || method == "HEAD" || method == "OPTIONS" || method == "QUERY"):
			// A recorded mutating verb in an override
			// header is the tunnel itself, not mere
			// header presence (2026-12-29 lane AX third
			// pass).
			add(ex, VerdictMutatingTunnel, true, headers, mutatingHeader)
		case served && headerAllSafe && len(mutating) == 0 &&
			(method == "GET" || method == "POST" || method == "HEAD" || method == "OPTIONS" || method == "QUERY"):
			add(ex, VerdictSafeTunnel, false,
				carriersOf(headers, safe), append(safe, headerTargets...))
		case served && len(headers) > 0 && (method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "QUERY"):
			add(ex, VerdictHeaderOnSafe, true, headers, targets)
		case served && len(headers) > 0 && method == "POST":
			add(ex, VerdictHeaderOnPost, false, headers, targets)
		case served && len(safe) > 0:
			add(ex, VerdictSafeTunnel, false, []string{"_method"}, safe)
		case refused && (len(targets) > 0 || len(headers) > 0):
			add(ex, VerdictRefused, false, carriersOf(headers, targets), targets)
		}
	}

	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, g := range groups {
		displays := map[string]bool{}
		for _, display := range g.identities {
			displays[display] = true
		}
		g.entry.Identities = sortedKeys(displays)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Carriers = sortedKeys(g.carriers)
		g.entry.Targets = sortedKeys(g.targets)
		rows = append(rows, row{entry: g.entry, origin: g.origin})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate, so a lookalike spelling of a method,
// identity or route word cannot split aggregation
// (2026-12-19 hardening, shadow precedent).
func foldLookalike(r rune) rune {
	if folded, ok := foldExtraLetter(r); ok {
		return folded
	}
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || r == '\u034f' ||
		(r >= '\ufe00' && r <= '\ufe0f') ||
		(r >= '\U000e0100' && r <= '\U000e01ef')
}

// normalizeLabel canonicalises an identity label for
// aggregation: lookalikes fold, format/bidi characters
// drop, whitespace collapses and case folds, so
// "Alice", fullwidth and bidi-split spellings are one
// identity and no label can inject report lines.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if isFormatRune(r) || r == utf8.RuneError ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return foldLookalike(r)
	}, label)
	return strings.ToLower(strings.Join(strings.Fields(cleaned), " "))
}

// normalizeMethod canonicalises a recorded method the
// same way, so a fullwidth or format-split safe verb is
// still recognised as the safe verb it spells.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range method {
		if r == utf8.RuneError || unicode.IsSpace(r) ||
			unicode.IsControl(r) || isFormatRune(r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		b.WriteRune(foldLookalike(r))
	}
	return strings.ToUpper(b.String())
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxp-", "xoxa-", "xoxr-", "xoxs-", "npm_", "pypi-",
	"-----begin", "whsec_", "hf_", "xoxe-",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string:
// a secret glued to a label or method is still the
// secret. Fields are judged token-shaped individually.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// displayLabel renders an identity key for output: a
// secret/email/token-shaped label redacts with a hash
// suffix so distinct labels stay distinct records, and
// length is bounded. Aggregation uses the full key.
func displayLabel(key string) string {
	if key == "" {
		return ""
	}
	if strings.ContainsAny(key, "@,;=:") || containsSecretShape(key) ||
		models.IsTokenPathSegment(key) {
		return "{redacted}~" + shortHash(key)
	}
	if utf8.RuneCountInString(key) > 128 {
		return string([]rune(key)[:64]) + "…~" + shortHash(key)
	}
	return key
}

// displayMethod renders a normalised method for output:
// a secret-shaped, over-long or non-method-shaped value
// (a credential recorded as the method) redacts instead
// of printing. Real methods are short letter tokens.
func displayMethod(method string) string {
	if method == "" {
		return ""
	}
	if containsSecretShape(method) ||
		models.IsTokenPathSegment(method) ||
		utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// canonicalOrigin is the grouping origin of a recorded
// URL: scheme and host folded, trailing dots trimmed,
// ports compared numerically with defaults dropped, and
// loopback spellings unified. It is a grouping key only,
// never rendered.
func canonicalOrigin(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		// Malformed recordings group by their raw
		// authority spelling, hashed so no credential
		// in it is carried anywhere.
		if i := strings.Index(rawURL, "://"); i >= 0 {
			rest := rawURL[i+3:]
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				rest = rest[:j]
			}
			return "raw~" + shortHash(strings.ToLower(rest))
		}
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	// Fullwidth/format fold only (wave-7 review): a
	// homoglyph host is a different origin and must not
	// pool with the Latin host it imitates; punycode and
	// inet_aton spellings of one host must pool.
	host = strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, host)
	host = strings.TrimRight(host, ".")
	host = decodePunycodeHost(host)
	if n, ok := parseAtonIPv4(host); ok {
		host = net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).String()
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
			if scheme == "https" && n == 443 || scheme == "http" && n == 80 ||
				scheme == "wss" && n == 443 || scheme == "ws" && n == 80 ||
				scheme == "ftp" && n == 21 {
				port = ""
			}
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func carriersOf(headers, targets []string) []string {
	out := append([]string{}, headers...)
	if len(targets) > 0 {
		out = append(out, "_method")
	}
	return out
}

// canonicalOverrideHeader maps a recorded header name
// to the override carrier it spells, or "" for any other
// header. Underscore spelling is the CGI-style conversion
// some stacks apply to header names and the HTTP_ prefix
// is the CGI environment form of the same header
// (2026-12-29 lane K); dots are normalised to hyphens by
// some servers/proxies, as the replay engine already
// assumes, so X.Http.Method.Override is the same carrier
// (lane D 2027-01-01).
func canonicalOverrideHeader(name string) string {
	normalised := strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(strings.TrimSpace(name)))
	// Exact spellings first: a literal
	// Http-Method-Override header is that carrier, not
	// the CGI-prefix reading of method-override.
	for _, canonical := range overrideHeaders {
		if normalised == canonical {
			return canonical
		}
	}
	for _, canonical := range overrideHeaders {
		if normalised == "http-"+canonical {
			return canonical
		}
	}
	return ""
}

// headerVerbParts splits one recorded override-header
// value into its comma parts: duplicate copies folded by
// a proxy or recorder arrive as "GET, DELETE", and stacks
// disagree on first-vs-last, so every part is judged
// (lane D 2027-01-01).
func headerVerbParts(value string) []string {
	folded := strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, value)
	parts := strings.Split(folded, ",")
	for i, part := range parts {
		parts[i] = strings.ToUpper(strings.Trim(part, " \t\r\n\f\v"))
	}
	return parts
}

// overrideHeaderTargets reads the recorded verb values
// of every override header copy: stacks disagree on
// first-vs-last duplicate headers, so a mutating verb in
// any copy counts (2026-12-29 lane AX third pass). A
// present-but-unrecorded value contributes nothing.
func overrideHeaderTargets(ex models.Exchange) []string {
	found := map[string]bool{}
	for _, header := range ex.RequestHeaders {
		if !header.Present || header.Value == "" ||
			canonicalOverrideHeader(header.Name) == "" {
			continue
		}
		for _, verb := range headerVerbParts(header.Value) {
			if isVerb(verb) {
				found[verb] = true
			}
		}
	}
	return sortedKeys(found)
}

// overrideHeadersAllSafe reports whether at least one
// override header is present and every present copy
// carries only known safe verbs. An unrecorded value or
// a non-verb part leaves the target unknown, so the
// shape is not known-safe (lane D 2027-01-01).
func overrideHeadersAllSafe(ex models.Exchange) bool {
	present := false
	for _, header := range ex.RequestHeaders {
		if !header.Present ||
			canonicalOverrideHeader(header.Name) == "" {
			continue
		}
		present = true
		if header.Value == "" {
			return false
		}
		for _, verb := range headerVerbParts(header.Value) {
			if !safeVerbs[verb] {
				return false
			}
		}
	}
	return present
}

// overrideHeaderNames names the override headers present
// in the captured request headers.
func overrideHeaderNames(ex models.Exchange) []string {
	found := map[string]bool{}
	for _, header := range ex.RequestHeaders {
		if !header.Present {
			continue
		}
		if canonical := canonicalOverrideHeader(header.Name); canonical != "" {
			found[canonical] = true
		}
	}
	return sortedKeys(found)
}

var (
	// Groups: disposition parameters before the name,
	// parameters after it, then the field value. A part
	// carrying filename= is a file upload, not a form
	// field: its content is not a _method value any
	// framework reads as the override verb, so such
	// matches are rejected in code (Lane AA). The name
	// may be quoted, single-quoted or a bare token, with
	// the array spelling (_method[], _method[0]) the
	// query/form read already accepts (lane D
	// 2027-01-01).
	// The full carrier-name list the query/form/JSON
	// reads judge, plus the PHP dot spellings, applies
	// in multipart and XML shapes too (lane D
	// 2027-01-01).
	multipartMethodRe = regexp.MustCompile("(?is)content-disposition:\\s*form-data;([^\\r\\n]*)\\bname\\s*=\\s*(?:[\"'](?:x[-_]http[-_]method[-_]override|http[._]method[._]override|_method_override|method[._]override|x[-_]forwarded[-_]method|http[-_]method|_method|\\.method)(?:\\[\\]|\\[\\d+\\])?[\"']|(?:x[-_]http[-_]method[-_]override|http[._]method[._]override|_method_override|method[._]override|x[-_]forwarded[-_]method|http[-_]method|_method|\\.method)(?:\\[\\]|\\[\\d+\\])?)([;\\s][^\\r\\n]*|)(?:\\r\\n|\\n)(?:[A-Za-z-]+:[^\\r\\n]*(?:\\r\\n|\\n))*(?:\\r\\n|\\n)([^\\r\\n]+)")
	// The element text is captured whole and decoded in
	// code: an XML parser resolves character references
	// (&#68;ELETE) and CDATA, and a quoted attribute
	// value may contain '>' (lane D 2027-01-01).
	xmlMethodRe = regexp.MustCompile(`(?is)<((?:[A-Za-z_][\w.-]*:)?(?:x[-_]http[-_]method[-_]override|http_method_override|_method_override|method_override|x[-_]forwarded[-_]method|http[-_]method|_method))(?:\s(?:[^>"']|"[^"]*"|'[^']*')*)?>((?:<!\[CDATA\[.*?\]\]>|[^<])*)</((?:[A-Za-z_][\w.-]*:)?(?:x[-_]http[-_]method[-_]override|http_method_override|_method_override|method_override|x[-_]forwarded[-_]method|http[-_]method|_method))\s*>`)
)

// methodParamTargets reads _method target verbs from the
// query string and request body, upper-cased. Only a real
// field counts: a query/form pair (percent-decoded name and
// value, & or ; separated), a top-level JSON field
// (duplicate keys all read — stacks disagree on
// first-vs-last), a multipart form field, or an XML
// element. _method text inside prose, a nested JSON object,
// a JSON string or a form value is not a field, and a value
// with trailing junk (DELETEfoo, DELETE%00) is not a verb.
func methodParamTargets(ex models.Exchange) []string {
	found := map[string]bool{}
	add := func(v string) {
		// ASCII whitespace only: a NBSP-padded verb
		// ("\u00a0DELETE") is not a verb any framework
		// honours, and TrimSpace would invent one
		// (wave 29). Lookalike/fullwidth spellings of
		// the verb fold (wave-7 review).
		folded := strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			return foldLookalike(r)
		}, v)
		if verb := strings.ToUpper(strings.Trim(folded, " \t\r\n\f\v")); isVerb(verb) {
			found[verb] = true
		}
	}
	isCarrierField := func(name string, phpStyle bool) bool {
		if phpStyle {
			// PHP converts dots and spaces in parameter
			// names to underscores before the framework
			// sees them, so .method and method.override
			// arrive as _method and method_override
			// (lane D 2027-01-01). Query/form pairs only:
			// JSON keys and matrix parameters are not
			// converted.
			name = strings.NewReplacer(".", "_", " ", "_").Replace(name)
		}
		// Array-notation carriers (_method[]=DELETE,
		// _method[0]=DELETE) are the same field to
		// PHP/Rails-style parameter parsing
		// (2026-12-29 lane AF second pass).
		if i := strings.Index(name, "["); i > 0 && strings.HasSuffix(name, "]") {
			inner := name[i+1 : len(name)-1]
			if inner == "" || strings.Trim(inner, "0123456789") == "" {
				name = name[:i]
			}
		}
		switch strings.ToLower(name) {
		case "_method", "http_method_override",
			"x_http_method_override", "x-http-method-override",
			// method_override is a carrier sibling
			// inventories already honour as the
			// effective verb (review 2026-12-28).
			"method_override", "_method_override",
			// Header-carrier spellings as parameters
			// (lane D 2027-01-01; planlint already
			// judges http-method as a tunnel parameter).
			"http-method", "http_method",
			"x-forwarded-method", "x_forwarded_method":
			return true
		}
		return false
	}
	// Matrix parameters (wave-7 review): ;_method=DELETE
	// glued to a path segment is read by the same
	// frameworks that read the query spelling.
	if parsed, err := url.Parse(ex.URL); err == nil {
		for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
			for _, pair := range strings.Split(seg, ";")[1:] {
				name, value, ok := strings.Cut(pair, "=")
				if !ok {
					continue
				}
				if decoded, err := url.PathUnescape(name); err == nil &&
					isCarrierField(decoded, false) {
					if v, err := url.QueryUnescape(value); err == nil {
						add(v)
					}
				}
			}
		}
	}
	rawQuery := ""
	if parsed, err := url.Parse(ex.URL); err == nil {
		rawQuery = parsed.RawQuery
	} else if i := strings.Index(ex.URL, "?"); i >= 0 {
		// A malformed path escape must not hide a real
		// _method query the framework still reads. A "?"
		// inside the fragment is not a query at all.
		if hash := strings.Index(ex.URL, "#"); hash < 0 || i < hash {
			rawQuery = ex.URL[i+1:]
			if j := strings.Index(rawQuery, "#"); j >= 0 {
				rawQuery = rawQuery[:j]
			}
		}
	}
	{
		// Manual pair split: url.ParseQuery drops pairs
		// after a semicolon some stacks honour.
		for _, pair := range strings.FieldsFunc(rawQuery, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, _ := strings.Cut(pair, "=")
			if decoded, err := url.QueryUnescape(name); err == nil &&
				isCarrierField(decoded, true) {
				if v, err := url.QueryUnescape(value); err == nil {
					add(v)
				}
			}
		}
	}
	// A UTF-8 BOM before a body is accepted by several
	// stacks; without stripping it a JSON body fell
	// through to form parsing and a form field's name
	// never matched (wave 29; form case 2026-12-19).
	body := strings.TrimPrefix(strings.TrimSpace(ex.RequestBody), "\ufeff")
	trimmed := strings.TrimSpace(body)
	// The recorded content-type decides how the framework
	// parsed the body, so it decides which carrier is
	// real: a form-shaped body sent as text/plain (or as
	// JSON) carries no _method field the framework read,
	// and a JSON body sent as form-urlencoded is one
	// opaque field name. Shape inference is only for
	// recordings with no content-type (Lane AA; the hpp
	// inventory already routed this way).
	for _, kind := range bodyKinds(ex, trimmed) {
		switch kind {
		case "json":
			for _, v := range jsonMethodTargets(trimmed) {
				add(v)
			}
		case "multipart":
			for _, m := range multipartMethodRe.FindAllStringSubmatch(body, -1) {
				if hasFilenameParam(m[1]) || hasFilenameParam(m[2]) {
					continue // file upload, not a form field
				}
				add(m[3])
			}
		case "xml":
			for _, m := range xmlMethodRe.FindAllStringSubmatch(body, -1) {
				// Mismatched open/close names are
				// malformed XML a parser rejects.
				if strings.EqualFold(m[1], m[3]) {
					add(decodeXMLText(m[2]))
				}
			}
		case "form":
			for _, pair := range strings.FieldsFunc(body, func(r rune) bool {
				return r == '&' || r == ';'
			}) {
				name, value, ok := strings.Cut(pair, "=")
				if !ok {
					continue
				}
				decodedName, err := url.QueryUnescape(strings.TrimSpace(name))
				if err != nil || !isCarrierField(decodedName, true) {
					continue
				}
				if v, err := url.QueryUnescape(value); err == nil {
					add(v)
				}
			}
		}
	}
	return sortedKeys(found)
}

// decodeXMLText resolves what an XML parser resolves in
// element text before the framework reads the verb: a
// CDATA wrapper and numeric character references
// (semicolon required, as XML requires). Anything else
// is left for add to reject as a non-verb.
func decodeXMLText(text string) string {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "<![CDATA[")
	text = strings.TrimSuffix(text, "]]>")
	if !strings.Contains(text, "&#") {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); {
		if text[i] == '&' && i+2 < len(text) && text[i+1] == '#' {
			j := i + 2
			base := 10
			if j < len(text) && (text[j] == 'x' || text[j] == 'X') {
				base = 16
				j++
			}
			start := j
			for j < len(text) && (text[j] >= '0' && text[j] <= '9' ||
				base == 16 && (text[j] >= 'a' && text[j] <= 'f' ||
					text[j] >= 'A' && text[j] <= 'F')) {
				j++
			}
			if j > start && j < len(text) && text[j] == ';' {
				if n, err := strconv.ParseInt(text[start:j], base, 32); err == nil &&
					n > 0 && n < 0x110000 {
					b.WriteRune(rune(n))
					i = j + 1
					continue
				}
			}
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// hasFilenameParam reports whether a Content-Disposition
// parameter run carries a real filename parameter —
// filename, the RFC 5987 filename*, or an RFC 2231
// continuation filename*0*/filename*1 — parsed as
// parameters, so filename= text inside a quoted value of
// another parameter does not count (lane D 2027-01-01).
func hasFilenameParam(params string) bool {
	for _, param := range splitQuoted(params, ';') {
		name, _, ok := strings.Cut(param, "=")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		name = strings.TrimSuffix(name, "*")
		if i := strings.Index(name, "*"); i >= 0 {
			// Continuation segment: filename*0, filename*1…
			if strings.Trim(name[i+1:], "0123456789") == "" &&
				len(name[i+1:]) > 0 {
				name = name[:i]
			}
		}
		if name == "filename" {
			return true
		}
	}
	return false
}

// splitQuoted splits s on sep outside double quotes,
// honouring backslash escapes inside them.
func splitQuoted(s string, sep byte) []string {
	var parts []string
	inQuotes := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuotes {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		default:
			if s[i] == sep && !inQuotes {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// bodyKinds names how the request body may have been
// parsed: "json", "form", "multipart", "xml", or "" for
// a body kind that carries no _method field. Recorded
// content-types win over body shape; duplicate records
// and comma-folded copies are all judged, because stacks
// disagree on first-vs-last (lane D 2027-01-01; the same
// rule duplicate override headers already follow here).
// Without a recorded value the shape is inferred.
func bodyKinds(ex models.Exchange, trimmed string) []string {
	values := models.HeaderValues(ex.RequestHeaders, "content-type")
	kinds := map[string]bool{}
	for _, ct := range values {
		for _, part := range splitQuoted(ct, ',') {
			mediaType, _, _ := strings.Cut(strings.ToLower(part), ";")
			mediaType = strings.Trim(mediaType, " \t\r\n\ufeff\u200b")
			if mediaType == "" {
				continue // blank copy: nothing recorded
			}
			switch {
			case mediaType == "application/x-www-form-urlencoded":
				kinds["form"] = true
			case mediaType == "multipart/form-data":
				kinds["multipart"] = true
			case mediaType == "application/json" || mediaType == "text/json" ||
				strings.HasSuffix(mediaType, "+json"):
				kinds["json"] = true
			case mediaType == "application/xml" || mediaType == "text/xml" ||
				strings.HasSuffix(mediaType, "+xml"):
				kinds["xml"] = true
			default:
				kinds[""] = true
			}
		}
	}
	if len(kinds) > 0 {
		return sortedKeys(kinds)
	}
	switch {
	case strings.HasPrefix(trimmed, "{"):
		return []string{"json"}
	case strings.Contains(strings.ToLower(trimmed), "content-disposition:"):
		return []string{"multipart"}
	case strings.HasPrefix(trimmed, "<"):
		return []string{"xml"}
	default:
		return []string{"form"}
	}
}

// jsonMethodTargets returns every top-level "_method"
// string value in a JSON object body, duplicates
// included. The body must be one whole, well-formed
// JSON object: a truncated object, a trailing comma or
// junk after the closing brace is a body the framework's
// parser rejected, so a partial scan must not invent a
// carrier from it (Lane AA).
func jsonMethodTargets(body string) []string {
	dec := json.NewDecoder(strings.NewReader(body))
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return nil
	}
	var out []string
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return nil
		}
		key, _ := keyToken.(string)
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil
		}
		switch strings.ToLower(key) {
		case "_method", "http_method_override",
			"x_http_method_override", "x-http-method-override",
			"method_override", "_method_override",
			"http-method", "http_method",
			"x-forwarded-method", "x_forwarded_method":
			if text, ok := value.(string); ok {
				out = append(out, text)
			}
		}
	}
	closeToken, err := dec.Token()
	if err != nil || closeToken != json.Delim('}') {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil // trailing content after the object
	}
	return out
}

func isVerb(v string) bool {
	return mutatingVerbs[v] || safeVerbs[v] || v == "POST"
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds secret-shaped segments, so no
// credential or object value prints in a template.
func templateOf(rawURL string) string {
	path := ""
	if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		path = parsed.Path
	} else {
		// Malformed escape: recover the path spelling
		// manually so the route still templates (and
		// scrubs) instead of collapsing to "/".
		rest := rawURL
		if i := strings.Index(rest, "://"); i >= 0 {
			rest = rest[i+3:]
			if j := strings.Index(rest, "/"); j >= 0 {
				rest = rest[j:]
			} else {
				rest = "/"
			}
		}
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		path = rest
	}
	segments := []string{}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		// Dot segments are path dressing every normalising
		// layer resolves; keeping them split one route
		// into two templates (Lane AA; methodmix already
		// normalised them).
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, cleanSegment(seg))
	}
	return "/" + strings.Join(segments, "/")
}

// scrubTemplate applies the same segment cleaning to a
// hand-built template before Detail renders it.
func scrubTemplate(template string) string {
	segments := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, cleanSegment(seg))
	}
	return "/" + strings.Join(segments, "/")
}

var credentialSegmentNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"token": true, "secret": true, "api_key": true,
	"apikey": true, "session": true, "auth": true,
	"authorization": true, "credential": true,
	"user": true, "username": true, "root": true,
}

// cleanSegment renders one path segment safe: lookalikes
// fold, format/bidi characters drop, ID spellings fold
// to {id} (keeping a colon sub-action or extension),
// credential pairs and secret shapes redact, and length
// is bounded. Plain structure (en:us, password-reset,
// {userId}) survives.
func cleanSegment(seg string) string {
	seg = strings.Map(func(r rune) rune {
		if isFormatRune(r) || unicode.IsControl(r) || r == utf8.RuneError ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		return foldLookalike(r)
	}, seg)
	if seg == "" {
		return "{redacted}"
	}
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	// Param-wrapped segment: a plain identifier name is
	// structure, anything else is a wrapped value.
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
		inner := seg[1 : len(seg)-1]
		if isIDShaped(inner) {
			return "{id}"
		}
		if plainIdentRe.MatchString(inner) && !containsSecretShape(inner) {
			return seg
		}
		return "{redacted}"
	}
	// Credential name=value / name:value pairs.
	for _, sep := range []string{"=", ":"} {
		if name, _, ok := strings.Cut(seg, sep); ok &&
			credentialSegmentNames[strings.ToLower(name)] {
			if sep == "=" {
				return strings.ToLower(name) + "={redacted}"
			}
			return "{redacted}"
		}
	}
	if strings.Contains(seg, "@") || containsSecretShape(seg) {
		return "{redacted}"
	}
	// Percent-encoded spellings judge decoded
	// (wave-7 review): %34%32 is the ID 42.
	if decoded, err := url.PathUnescape(seg); err == nil && decoded != seg {
		if isIDShaped(decoded) {
			return "{id}"
		}
		if strings.Contains(decoded, "@") || containsSecretShape(decoded) {
			return "{redacted}"
		}
	}
	// Colon custom method / extension on an ID.
	if i := strings.Index(seg, ":"); i > 0 && isIDShaped(seg[:i]) &&
		plainIdentRe.MatchString(seg[i+1:]) {
		return "{id}:" + seg[i+1:]
	}
	if i := strings.LastIndex(seg, "."); i > 0 && isIDShaped(seg[:i]) &&
		plainIdentRe.MatchString(seg[i+1:]) {
		return "{id}." + seg[i+1:]
	}
	if isIDShaped(seg) {
		return "{id}"
	}
	return models.FoldPathSegment(seg)
}

func isIDShaped(seg string) bool {
	inner := strings.TrimSuffix(strings.TrimPrefix(seg, "{"), "}")
	return uuidRe.MatchString(inner) || objectIDRe.MatchString(inner) ||
		numericRe.MatchString(seg) || prefixedIDRe.MatchString(seg)
}

var (
	uuidRe       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe   = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe    = regexp.MustCompile(`^-?\d+$`)
	prefixedIDRe = regexp.MustCompile(`(?i)^(?:usr|user|doc|ord|order|inv|acct|account|cust|customer|item|prod|product|txn|tx|ref|id)[-_]\d+(?:[-_]\d+)*$`)
	plainIdentRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
)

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
	for s := range m {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// decodePunycodeHost decodes xn-- labels so punycode
// and unicode spellings of one host pool (wave-7
// review; decoder mirrors pathnorm's).
func decodePunycodeHost(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := decodePunycodeLabel(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
}

func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			tt := tmin
			if k > bias {
				tt = k - bias
				if tt > tmax {
					tt = tmax
				}
			}
			if digit < tt {
				break
			}
			w *= base - tt
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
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
			// decimal with 8/9; aton reads it as octal
			// only when valid, else decimal in some
			// stacks — treat plain digits as decimal.
			v, err = strconv.ParseUint(part, 10, 32)
			if err != nil {
				return 0, false
			}
		}
		vals[i] = v
	}
	// Last part fills the remaining bytes.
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

// foldExtraLetter folds math/circled/squared/small-cap
// letter spellings to the ASCII letter they imitate
// (wave-7 review): a destructive verb spelled with them
// is the same verb to a normalising server.
func foldExtraLetter(r rune) (rune, bool) {
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'}, {0x1d44e, 'a'},
		{0x1d468, 'A'}, {0x1d482, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'}, {0x1d586, 'a'},
		{0x1d5a0, 'A'}, {0x1d5ba, 'a'}, {0x1d5d4, 'A'}, {0x1d5ee, 'a'},
		{0x1d608, 'A'}, {0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
		{0x24b6, 'A'}, {0x24d0, 'a'}, {0x249c, 'a'},
		{0x1f130, 'A'}, {0x1f170, 'A'}, {0x1f1e6, 'A'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + (r - block.start), true
		}
	}
	if r == 0x210e {
		return 'h', true
	}
	if small, ok := smallCaps[r]; ok {
		return small, true
	}
	return r, false
}

var smallCaps = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z',
}
