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
//     target (PUT/PATCH/DELETE, or POST through a safe
//     verb) tunnelled through GET or POST and served 2xx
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
}

var mutatingVerbs = map[string]bool{
	"PUT": true, "PATCH": true, "DELETE": true,
}

var safeVerbs = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true,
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
	identities := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		identities = append(identities, displayLabel(normalizeLabel(id)))
	}
	carriers := make([]string, 0, len(e.Carriers))
	for _, c := range e.Carriers {
		if c == "_method" || containsString(overrideHeaders, c) {
			carriers = append(carriers, c)
		}
	}
	targets := make([]string, 0, len(e.Targets))
	for _, target := range e.Targets {
		if isVerb(target) {
			targets = append(targets, target)
		}
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictMutatingTunnel:
		return fmt.Sprintf("%s %s tunnelled a mutating verb (%s) through _method and was served (%s) — signal only: verb-keyed authorisation, WAF and CSRF controls may have judged the outer verb, not the tunnelled one; fix if confirmed: disable method override, or authorise on the effective verb after override resolution",
			method, template, strings.Join(targets, ", "), seen)
	case VerdictHeaderOnSafe:
		return fmt.Sprintf("%s %s carried a method-override header (%s) on a safe verb and was served (%s) — signal only: the target verb is not recorded, but any override on a safe verb is the bypass shape; fix if confirmed: ignore override headers on safe verbs and authorise on the effective verb",
			method, template, strings.Join(carriers, ", "), seen)
	case VerdictHeaderOnPost:
		return fmt.Sprintf("%s %s carried a method-override header (%s) on POST and was served (%s) — common REST tunnelling, inventoried quiet; confirm authorisation judges the effective verb",
			method, template, strings.Join(carriers, ", "), seen)
	case VerdictSafeTunnel:
		return fmt.Sprintf("%s %s tunnelled a safe verb (%s) through _method and was served (%s) — inventoried quiet",
			method, template, strings.Join(targets, ", "), seen)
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
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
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

		mutating := []string{}
		safe := []string{}
		for _, t := range targets {
			switch {
			case mutatingVerbs[t]:
				mutating = append(mutating, t)
			case t == "POST" && (method == "GET" || method == "HEAD" || method == "OPTIONS"):
				// POST is not a safe verb: tunnelling it
				// through GET/HEAD rides past the same
				// safe-verb controls DELETE does.
				mutating = append(mutating, t)
			case safeVerbs[t]:
				safe = append(safe, t)
			}
		}

		switch {
		case served && len(mutating) > 0 && (method == "GET" || method == "POST" || method == "HEAD" || method == "OPTIONS"):
			add(ex, VerdictMutatingTunnel, true, []string{"_method"}, mutating)
		case served && len(headers) > 0 && (method == "GET" || method == "HEAD" || method == "OPTIONS"):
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
		if isFormatRune(r) || r == utf8.RuneError {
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
			unicode.IsControl(r) || isFormatRune(r) {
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
	"-----begin",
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
	if strings.Contains(key, "@") || containsSecretShape(key) ||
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
	host = strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, host)
	host = strings.TrimRight(host, ".")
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
			if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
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

// overrideHeaderNames names the override headers present
// in the captured request headers.
func overrideHeaderNames(ex models.Exchange) []string {
	found := map[string]bool{}
	for _, name := range overrideHeaders {
		// Underscore spelling is the CGI-style conversion
		// some stacks apply to header names.
		if models.HasHeader(ex.RequestHeaders, name) ||
			models.HasHeader(ex.RequestHeaders, strings.ReplaceAll(name, "-", "_")) {
			found[name] = true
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
	// may be quoted, single-quoted or a bare token.
	multipartMethodRe = regexp.MustCompile("(?is)content-disposition:\\s*form-data;([^\\r\\n]*)\\bname\\s*=\\s*(?:[\"']_method[\"']|_method)([;\\s][^\\r\\n]*|)(?:\\r\\n|\\n)(?:[A-Za-z-]+:[^\\r\\n]*(?:\\r\\n|\\n))*(?:\\r\\n|\\n)([^\\r\\n]+)")
	xmlMethodRe       = regexp.MustCompile(`(?is)<(?:[A-Za-z_][\w.-]*:)?_method(?:\s[^>]*)?>\s*(?:<!\[CDATA\[\s*)?([A-Za-z]+)\s*(?:\]\]>)?\s*</(?:[A-Za-z_][\w.-]*:)?_method>`)
	filenameParamRe   = regexp.MustCompile(`(?i)\bfilename\s*=`)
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
		// (wave 29).
		if verb := strings.ToUpper(strings.Trim(v, " \t\r\n\f\v")); isVerb(verb) {
			found[verb] = true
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
				strings.EqualFold(decoded, "_method") {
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
	switch bodyKind(ex, trimmed) {
	case "json":
		for _, v := range jsonMethodTargets(trimmed) {
			add(v)
		}
	case "multipart":
		for _, m := range multipartMethodRe.FindAllStringSubmatch(body, -1) {
			if filenameParamRe.MatchString(m[1]) ||
				filenameParamRe.MatchString(m[2]) {
				continue // file upload, not a form field
			}
			add(m[3])
		}
	case "xml":
		for _, m := range xmlMethodRe.FindAllStringSubmatch(body, -1) {
			add(m[1])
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
			if err != nil || !strings.EqualFold(decodedName, "_method") {
				continue
			}
			if v, err := url.QueryUnescape(value); err == nil {
				add(v)
			}
		}
	}
	return sortedKeys(found)
}

// bodyKind names how the request body was parsed:
// "json", "form", "multipart", "xml", or "" for a body
// kind that carries no _method field. A recorded
// content-type wins over body shape; without one the
// shape is inferred as before.
func bodyKind(ex models.Exchange, trimmed string) string {
	if ct, ok := models.HeaderValue(ex.RequestHeaders, "content-type"); ok &&
		strings.TrimSpace(ct) != "" {
		mediaType, _, _ := strings.Cut(strings.ToLower(ct), ";")
		mediaType = strings.TrimSpace(mediaType)
		switch {
		case mediaType == "application/x-www-form-urlencoded":
			return "form"
		case mediaType == "multipart/form-data":
			return "multipart"
		case mediaType == "application/json" || mediaType == "text/json" ||
			strings.HasSuffix(mediaType, "+json"):
			return "json"
		case mediaType == "application/xml" || mediaType == "text/xml" ||
			strings.HasSuffix(mediaType, "+xml"):
			return "xml"
		default:
			return ""
		}
	}
	switch {
	case strings.HasPrefix(trimmed, "{"):
		return "json"
	case strings.Contains(strings.ToLower(trimmed), "content-disposition:"):
		return "multipart"
	case strings.HasPrefix(trimmed, "<"):
		return "xml"
	default:
		return "form"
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
		if strings.EqualFold(key, "_method") {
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
		if isFormatRune(r) || unicode.IsControl(r) || r == utf8.RuneError {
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
	if containsSecretShape(seg) {
		return "{redacted}"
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
