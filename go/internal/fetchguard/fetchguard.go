// Package fetchguard inventories fetch() call shapes in
// recorded HTML/JS bodies whose URL argument is a string
// literal, together with literal credentials/mode options
// in the same call.
//
// Why it matters: fetch is where credentialed cross-origin
// calls are declared. credentials:"include" to another
// host sends cookies with a request the other origin can
// read the answer to only if CORS allows — but the
// request itself still fires with the user's cookies,
// which is the CSRF-shaped half of the risk. An https
// page fetching http leaks the exchange to the network,
// and mode:"no-cors" is the opaque-response shape worth
// seeing beside the ordinary same-origin calls.
//
// Verdicts:
//   - fetchguard_credentialed_cross_origin (loud):
//     credentials:"include" with a literal target on
//     another host.
//   - fetchguard_http_downgrade (loud): https page,
//     literal http target.
//   - fetchguard_no_cors (quiet): mode:"no-cors" and no
//     loud shape on the same call.
//   - fetchguard_cross_origin (quiet): literal target on
//     another host, no credentialed/no-cors shape.
//   - fetchguard_same_origin (quiet): literal
//     same-origin target — the ordinary shape.
//
// Literal URL arguments only: fetch(variable) and
// fetch(new Request(...)) are not inventoried, because
// the target is not in the recording. Non-http(s) literal
// schemes (data:, blob:) are skipped. Target categories
// and option values are recorded; target URLs, hosts and
// bodies never are. Signals, not findings: a credentialed
// cross-origin call to a first-party API subdomain is a
// normal architecture — a human confirms.
package fetchguard

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCredentialedCrossOrigin = "fetchguard_credentialed_cross_origin"
	VerdictHTTPDowngrade           = "fetchguard_http_downgrade"
	VerdictNoCORS                  = "fetchguard_no_cors"
	VerdictCrossOrigin             = "fetchguard_cross_origin"
	VerdictSameOrigin              = "fetchguard_same_origin"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated fetchguard signal. Shapes carries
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
	e = reviewCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictCredentialedCrossOrigin:
		return fmt.Sprintf("%s %s fetches a literal cross-origin target with credentials:\"include\" (%s) — the request fires with the user's cookies to another host; signal only: a first-party API subdomain looks like this; fix if confirmed: scope credentials to origins that need them and require CSRF tokens on state-changing calls; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPDowngrade:
		return fmt.Sprintf("%s %s is an https page fetching a literal http target (%s) — the exchange downgrades to cleartext; fix if confirmed: fetch the https target; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNoCORS:
		return fmt.Sprintf("%s %s fetches with mode:\"no-cors\" (%s) — opaque responses the page cannot inspect; inventoried beside the ordinary shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s fetches a literal cross-origin target (%s) — inventoried beside the same-origin shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOrigin:
		return fmt.Sprintf("%s %s fetches a literal same-origin target (%s) — the ordinary shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged fetchguard verdict (%s) — no fetch shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories fetch() in served HTML/JS
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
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
		decoded := decodeAuthorityHost(ex.URL)
		page, err := url.Parse(decoded)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		if decoded == ex.URL {
			template = templateOfURL(page)
		}
		// Hoisted out of add: a body with thousands of
		// hits must not re-normalise the method/label or
		// rebuild the group key per hit.
		method := normalizeMethod(ex.Method)
		label := normalizeLabel(ex.IdentityLabel)
		keyPrefix := reviewOriginKey(ex.URL) + "\x00" + method + "\x00" + template + "\x00"
		byVerdict := map[string]*agg{}
		add := func(verdict string, loud bool, shape string) {
			g, ok := byVerdict[verdict]
			if !ok {
				g, ok = groups[keyPrefix+verdict]
				if ok {
					byVerdict[verdict] = g
				}
			}
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					origin:     reviewOriginKey(ex.URL),
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[keyPrefix+verdict] = g
				byVerdict[verdict] = g
			}
			g.entry.Hits++
			if label != "" {
				g.identities[label] = true
			}
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		for _, snippet := range snippetsFor(ex, body) {
			scan(snippet, page, add)
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// fetchMatch is one fetch call shape: a bare fetch, a
// qualified window/globalThis/self fetch, or the
// bracketed window['fetch'] spelling (placeholderStart
// >= 0, spanning the placeholder index digits). A
// bracketed name built from concatenated or
// parenthesised literals (window['fet'+'ch']) instead
// sets bracketExpr, spanning the whole literal
// expression between the brackets.
type fetchMatch struct {
	start, end                       int
	qualifier                        string
	placeholderStart, placeholderEnd int
	bracketExpr                      bool
	bracketStart, bracketEnd         int
}

// The fetch patterns are parsed manually at candidate
// starts (occurrences of fetch/window/globalThis/self)
// instead of running a regexp NFA over every byte of a
// 256KiB body. The parsers accept the shapes the
// original patterns did, plus a bracketed name built
// from concatenated/parenthesised literals
// (window['fet'+'ch'], 2026-12-29):
//
//	(?:(window|globalThis|self)\s*(?:(?:\?\.\s*|\.\s*)fetch|
//	  (?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\])|fetch)\s*(?:\?\.)?\s*\(
//	fetch\s*(?:\?\.)?\s*\.\s*call\s*\(
//
// Candidate iteration replicates FindAll's leftmost,
// non-overlapping consumption. Differential tests pin
// the parsers against the original regexps.
func keywordStarts(code string, words ...string) []int {
	var starts []int
	for _, word := range words {
		for i := 0; ; {
			j := strings.Index(code[i:], word)
			if j < 0 {
				break
			}
			starts = append(starts, i+j)
			i += j + 1
		}
	}
	sort.Ints(starts)
	return starts
}

// isRegexSpace reports whether c is in the regexp \s
// class [\t\n\f\r ].
func isRegexSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func skipRegexSpace(code string, i int) int {
	for i < len(code) && isRegexSpace(code[i]) {
		i++
	}
	return i
}

func forEachFetchMatch(code string, fn func(m fetchMatch)) {
	next := 0
	for _, start := range keywordStarts(code, "fetch", "window", "globalThis", "self") {
		if start < next {
			continue
		}
		m, ok := matchFetch(code, start)
		if !ok {
			continue
		}
		next = m.end
		fn(m)
	}
}

func matchFetch(code string, start int) (fetchMatch, bool) {
	m := fetchMatch{start: start, placeholderStart: -1, placeholderEnd: -1}
	i := start
	for _, qualifier := range []string{"window", "globalThis", "self"} {
		if strings.HasPrefix(code[start:], qualifier) {
			m.qualifier = qualifier
			i = skipRegexSpace(code, start+len(qualifier))
			break
		}
	}
	if m.qualifier == "" {
		if !strings.HasPrefix(code[start:], "fetch") {
			return m, false
		}
		i = start + len("fetch")
	} else {
		switch {
		case strings.HasPrefix(code[i:], "?."):
			j := skipRegexSpace(code, i+2)
			if j < len(code) && code[j] == '[' {
				end, ps, pe, expr, bs, be, ok := matchBracketPlaceholder(code, j)
				if !ok {
					return m, false
				}
				m.placeholderStart, m.placeholderEnd = ps, pe
				m.bracketExpr, m.bracketStart, m.bracketEnd, i = expr, bs, be, end
			} else if strings.HasPrefix(code[j:], "fetch") {
				i = j + len("fetch")
			} else {
				return m, false
			}
		case i < len(code) && code[i] == '.':
			j := skipRegexSpace(code, i+1)
			if !strings.HasPrefix(code[j:], "fetch") {
				return m, false
			}
			i = j + len("fetch")
		case i < len(code) && code[i] == '[':
			end, ps, pe, expr, bs, be, ok := matchBracketPlaceholder(code, i)
			if !ok {
				return m, false
			}
			m.placeholderStart, m.placeholderEnd = ps, pe
			m.bracketExpr, m.bracketStart, m.bracketEnd, i = expr, bs, be, end
		default:
			return m, false
		}
	}
	i = skipRegexSpace(code, i)
	if strings.HasPrefix(code[i:], "?.") {
		i = skipRegexSpace(code, i+2)
	}
	if i >= len(code) || code[i] != '(' {
		return m, false
	}
	m.end = i + 1
	return m, true
}

// matchBracketPlaceholder parses a bracketed literal
// member name at i: \[\s*\x01([0-9]+)\x02\s*\], or a
// concatenation/parenthesisation of such literals
// (window['fet'+'ch'], window[('fetch')]). A single
// plain literal reports its placeholder digits span; a
// compound expression reports expr with the expression
// span for literalExpr to evaluate. Anything glued to
// a dynamic part fails.
func matchBracketPlaceholder(code string, i int) (end, digitsStart, digitsEnd int, expr bool, exprStart, exprEnd int, ok bool) {
	j := skipSpace(code, i+1)
	exprStart = j
	operands, depth := 0, 0
	compound := false
	expectOperand := true
	lastEnd := j
	for j < len(code) {
		j = skipSpace(code, j)
		if j >= len(code) {
			break
		}
		if expectOperand {
			switch {
			case code[j] == '(':
				depth++
				compound = true
				j++
			case code[j] == '\x01':
				ds := j + 1
				k := ds
				for k < len(code) && code[k] >= '0' && code[k] <= '9' {
					k++
				}
				if k == ds || k >= len(code) || code[k] != '\x02' {
					return 0, 0, 0, false, 0, 0, false
				}
				if operands == 0 {
					digitsStart, digitsEnd = ds, k
				}
				operands++
				j = k + 1
				lastEnd = j
				expectOperand = false
			default:
				return 0, 0, 0, false, 0, 0, false
			}
			continue
		}
		switch {
		case code[j] == '+':
			compound = true
			j++
			expectOperand = true
		case code[j] == ')' && depth > 0:
			depth--
			j++
			lastEnd = j
		case code[j] == ']' && depth == 0:
			if !compound {
				return j + 1, digitsStart, digitsEnd, false, 0, 0, true
			}
			return j + 1, -1, -1, true, exprStart, lastEnd, true
		default:
			return 0, 0, 0, false, 0, 0, false
		}
	}
	return 0, 0, 0, false, 0, 0, false
}

func forEachFetchCallMatch(code string, fn func(start, end int)) {
	next := 0
	for _, start := range keywordStarts(code, "fetch") {
		if start < next {
			continue
		}
		end, ok := matchFetchCall(code, start)
		if !ok {
			continue
		}
		next = end
		fn(start, end)
	}
}

func matchFetchCall(code string, start int) (int, bool) {
	i := skipRegexSpace(code, start+len("fetch"))
	if strings.HasPrefix(code[i:], "?.") {
		i = skipRegexSpace(code, i+2)
	}
	if i >= len(code) || code[i] != '.' {
		return 0, false
	}
	i = skipRegexSpace(code, i+1)
	if !strings.HasPrefix(code[i:], "call") {
		return 0, false
	}
	i = skipRegexSpace(code, i+len("call"))
	if i >= len(code) || code[i] != '(' {
		return 0, false
	}
	return i + 1, true
}

// scan inventories one body over lexed code. add records
// one hit.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	// Review 2026-12-29c rewrite first: a fetch assembled
	// by Reflect.get/eval string concatenation may carry
	// no "fet" substring until it is canonicalised.
	body = rewrite20261229c(body)
	if !strings.Contains(body, "fet") && !strings.Contains(body, `\u`) {
		return // keyword prefilter: no fetch spelling possible
	}
	code, literals := lexJS(body)
	code = normalizeParenFetch29b(rewriteGlobalAliasChain29b(code))
	shadowed := shadowedNames(code)
	pageOrigin := originHost(page)
	record := func(literal string, options map[string]optValue) {
		target := targetKindWithOrigin(page, pageOrigin, literal)
		if target == "script-scheme" || target == "data-scheme" ||
			target == "other-scheme" || target == "unparseable" {
			return
		}
		credentials, mode := "", ""
		if v, ok := options["credentials"]; ok && v.isStr {
			switch v.str {
			case "include", "same-origin", "omit":
				credentials = v.str
			}
		}
		if v, ok := options["mode"]; ok && v.isStr {
			switch v.str {
			case "no-cors", "cors", "same-origin", "navigate":
				mode = v.str
			}
		}
		shape := "fetch:" + target
		if credentials != "" {
			shape += ":credentials=" + credentials
		}
		if mode != "" {
			shape += ":mode=" + mode
		}
		loud := false
		if target == "http-downgrade" {
			add(VerdictHTTPDowngrade, true, shape)
			loud = true
		}
		if credentials == "include" &&
			(target == "cross-origin" || target == "http-downgrade") {
			add(VerdictCredentialedCrossOrigin, true, shape)
			loud = true
		}
		if loud {
			return
		}
		switch {
		case mode == "no-cors":
			add(VerdictNoCORS, false, shape)
		case target == "cross-origin":
			add(VerdictCrossOrigin, false, shape)
		default:
			add(VerdictSameOrigin, false, shape)
		}
	}
	forEachFetchMatch(code, func(m fetchMatch) {
		if identBefore(code, m.start) {
			return
		}
		// A member call like api.fetch(...) is not the
		// global fetch; x.window.fetch is a shadow.
		if prev := prevNonSpace(code, m.start); prev == '.' {
			return
		}
		if m.bracketExpr {
			name, next, ok := literalExpr(code, m.bracketStart, literals)
			if !ok || next != m.bracketEnd || name != "fetch" {
				return
			}
		} else if m.placeholderStart >= 0 {
			if name, ok := placeholderValue(code, m.placeholderStart, m.placeholderEnd, literals); !ok || name != "fetch" {
				return
			}
		}
		if m.qualifier == "" && shadowed["fetch"] {
			return // locally declared fetch is not the global
		}
		if m.qualifier != "" && shadowed[m.qualifier] {
			return
		}
		literal, ok := literalArg(code, m.end, literals)
		if !ok {
			// Review 2026-12-28: fetch(new Request(
			// url, init)) — outer init overrides the
			// Request's own options.
			var inner map[string]optValue
			literal, inner, ok = unwrapConstructorArg(
				code, m.end, literals, "Request")
			if !ok {
				return
			}
			options := inner
			if options == nil {
				options = map[string]optValue{}
			}
			for k, v := range parseOptions(
				callWindow(code, m.end-1), literals) {
				options[k] = v
			}
			// A plain same-origin Request with no
			// credentials option stays unreported
			// (pinned literal-only shape).
			if _, has := options["credentials"]; !has {
				target := targetKind(page, literal)
				if target != "cross-origin" &&
					target != "http-downgrade" {
					return
				}
			}
			record(literal, options)
			return
		}
		record(literal, parseOptions(callWindow(code, m.end-1), literals))
	})
	// fetch.call(window, "url", {...}) spelling.
	if !shadowed["fetch"] && strings.Contains(code, "call") {
		forEachFetchCallMatch(code, func(start, end int) {
			if identBefore(code, start) {
				return
			}
			if prev := prevNonSpace(code, start); prev == '.' {
				return
			}
			window := callWindow(code, end-1)
			second, ok := argAt(window, 1)
			if !ok {
				return
			}
			literal, next, ok := literalExpr(second, 0, literals)
			if !ok || skipSpace(second, next) != len(second) {
				return
			}
			var options map[string]optValue
			if third, ok := argAt(window, 2); ok {
				options = parseObjectLiteral(strings.TrimSpace(third), literals)
			}
			record(literal, options)
		})
	}

}

// shadowedNames reports which of fetch/window/globalThis/
// self the snippet declares locally (function/class/
// const/let/var, parameter, catch binding, destructured
// import shape). Snippet-level and scope-blind by design:
// a shadowed bare name is quiet, qualified spellings of
// an unshadowed global still count. Each name occurrence
// is checked against the declaration contexts directly;
// the previous version ran four regexp scans over the
// whole snippet.
func shadowedNames(code string) map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{"fetch", "window", "globalThis", "self"} {
		if shadowedName(code, name) {
			out[name] = true
		}
	}
	return out
}

func shadowedName(code, name string) bool {
	for next := 0; next < len(code); {
		j := strings.Index(code[next:], name)
		if j < 0 {
			return false
		}
		start := next + j
		end := start + len(name)
		next = start + 1
		boundaryAfter := end >= len(code) || !isIdentByte(code[end])
		// (function|class|const|let|var)\s+name\b — the
		// keyword needs no boundary of its own, exactly
		// as the pattern had it.
		if boundaryAfter {
			i := start
			for i > 0 && isRegexSpace(code[i-1]) {
				i--
			}
			if i < start {
				for _, keyword := range []string{"function", "class", "const", "let", "var"} {
					if strings.HasSuffix(code[:i], keyword) {
						return true
					}
				}
			}
			// catch\s*\(\s*name\b
			i = start
			for i > 0 && isRegexSpace(code[i-1]) {
				i--
			}
			if i > 0 && code[i-1] == '(' {
				k := i - 1
				for k > 0 && isRegexSpace(code[k-1]) {
					k--
				}
				if strings.HasSuffix(code[:k], "catch") {
					return true
				}
			}
		}
		// \(\s*name\s*[,)] and \{\s*name\s*[,}=:]
		i := start
		for i > 0 && isRegexSpace(code[i-1]) {
			i--
		}
		if i > 0 && (code[i-1] == '(' || code[i-1] == '{') {
			k := skipRegexSpace(code, end)
			if k < len(code) {
				if code[i-1] == '(' && (code[k] == ',' || code[k] == ')') {
					return true
				}
				if code[i-1] == '{' && (code[k] == ',' || code[k] == '}' ||
					code[k] == '=' || code[k] == ':') {
					return true
				}
			}
		}
		// name\s*=>
		if k := skipRegexSpace(code, end); strings.HasPrefix(code[k:], "=>") {
			return true
		}
	}
	return false
}

// targetKind classifies a literal target against the
// page origin. Categories only — the target itself is
// never recorded. "cross-origin" means a different host
// (a scheme-only difference is the downgrade shape);
// default ports are normalised away. Browser URL cleanup
// applies: leading C0/space trimmed, tab/LF/CR removed,
// backslashes read as slashes for special schemes.
func targetKind(page *url.URL, literal string) string {
	return targetKindWithOrigin(page, originHost(page), literal)
}

func targetKindWithOrigin(page *url.URL, pageOrigin, literal string) string {
	cleaned := strings.TrimFunc(literal, func(r rune) bool { return r <= ' ' })
	if strings.ContainsAny(cleaned, "\t\r\n\\") {
		cleaned = perfReplacer1.Replace(cleaned)
		cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	}
	// Review 2026-12-28b: extra slashes in a
	// protocol-relative target still name the authority
	// (///host and ////host fetch from host).
	if strings.HasPrefix(cleaned, "//") {
		cleaned = "//" + strings.TrimLeft(cleaned, "/")
	}
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		if hasPrefixFoldASCII(cleaned, scheme) {
			return "script-scheme"
		}
	}
	if hasPrefixFoldASCII(cleaned, "data:") {
		return "data-scheme"
	}
	ref, err := url.Parse(decodeAuthorityHost(cleaned))
	if err != nil {
		return "unparseable"
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") &&
		!strings.EqualFold(ref.Scheme, "https") {
		return "other-scheme"
	}
	resolved := page.ResolveReference(ref)
	if strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") &&
		!isLoopbackHost(resolved.Hostname()) {
		// Loopback is a secure context: https page to
		// http://127.0.0.1 is not a cleartext downgrade.
		return "http-downgrade"
	}
	if pageOrigin != originHost(resolved) {
		return "cross-origin"
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) {
		return "cross-origin"
	}
	return "same-origin"
}

// hasPrefixFoldASCII reports whether s starts with the
// lower-case ASCII prefix, folding ASCII case only —
// without lower-casing a possibly huge literal.
func hasPrefixFoldASCII(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != prefix[i] {
			return false
		}
	}
	return true
}

// originHost is the canonical host: lower-cased, IP
// spellings folded (127.1, 0x7f000001 and 2130706433 are
// 127.0.0.1 to a browser), default port stripped even
// with leading zeros (:0443), other ports normalised.
func originHost(u *url.URL) string {
	host := reviewHost(u.Hostname())
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone is not part of the origin
	}
	// Only a digit-led host can be an IPv4 spelling and
	// only a colon-bearing host an IPv6 literal; skip
	// both parses (and canonicalIPv4's split) for the
	// ordinary DNS name.
	if host != "" && (host[0] >= '0' && host[0] <= '9' || strings.Contains(host, ":")) {
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		} else if canonical, ok := canonicalIPv4(host); ok {
			host = canonical
		}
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

// decodeAuthorityHost percent-decodes the host of an
// absolute or protocol-relative URL as a browser does
// (https://%61pi.example.test is api.example.test);
// url.Parse alone rejects such hosts and the call would
// be skipped entirely.
func decodeAuthorityHost(raw string) string {
	rest := raw
	prefix := ""
	if i := strings.Index(rest, "://"); i >= 0 {
		prefix, rest = rest[:i+3], rest[i+3:]
	} else if strings.HasPrefix(rest, "//") {
		prefix, rest = "//", rest[2:]
	} else {
		return raw
	}
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	userinfo := ""
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, authority = authority[:i+1], authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		if i := strings.Index(authority, "]"); i >= 0 {
			host, port = authority[:i+1], authority[i+1:]
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, port = authority[:i], authority[i:]
	}
	if !strings.Contains(host, "%") {
		return raw
	}
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	return prefix + userinfo + host + port + tail
}

func isLoopbackHost(host string) bool {
	host = reviewHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if canonical, ok := canonicalIPv4(host); ok {
		if ip := net.ParseIP(canonical); ip != nil {
			return ip.IsLoopback()
		}
	}
	return false
}

func normalizeLabel(label string) string {
	return reviewLabel(label)
}

func normalizeMethod(method string) string {
	return reviewMethod(method)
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
	out.Grow(len(src))
	var literals []jsLiteral
	lexJSInto(blankHTMLComments(src), &out, &literals, 0)
	return out.String(), literals
}

func blankHTMLComments(src string) string {
	if !strings.Contains(src, "<!--") {
		return src
	}
	// Single pass over one byte copy. The --!> search
	// must be bounded by the --> position: searching
	// the whole remainder for a terminator that is not
	// there made a body of many comments quadratic
	// (20k comments, ~400ms measured).
	b := []byte(src)
	for i := 0; i < len(b); {
		start := bytes.Index(b[i:], []byte("<!--"))
		if start < 0 {
			break
		}
		start += i
		rest := b[start+4:]
		stop := len(b)
		switch {
		case bytes.HasPrefix(rest, []byte(">")):
			stop = start + 5
		case bytes.HasPrefix(rest, []byte("->")):
			stop = start + 6
		default:
			end := bytes.Index(rest, []byte("-->"))
			limit := len(rest)
			if end >= 0 && end+3 < limit {
				limit = end + 3
			}
			if alt := bytes.Index(rest[:limit], []byte("--!>")); alt >= 0 && (end < 0 || alt < end) {
				end = alt
			}
			if end >= 0 {
				stop = start + 4 + end + 3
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

func lexJSInto(src string, out *strings.Builder, literals *[]jsLiteral, depth int) {
	if depth > 100 {
		out.WriteByte(' ')
		return
	}
	prevSignificant := byte(0)
	// The tracked word is capped (only keyword
	// comparison reads it, and an uncapped append makes
	// a huge identifier quadratic); a fixed buffer
	// avoids an allocation per character.
	var lastWordBuf [24]byte
	lastWordLen := 0
	appendWord := func(add string) {
		if lastWordLen > 16 {
			return
		}
		lastWordLen += copy(lastWordBuf[lastWordLen:], add)
	}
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
			value, dynamic, interpolations, next := scanLiteralDepth(src, i, depth)
			var num [20]byte
			out.WriteByte('\x01')
			out.Write(strconv.AppendInt(num[:0], int64(len(*literals)), 10))
			out.WriteByte('\x02')
			*literals = append(*literals, jsLiteral{value, dynamic})
			i = next
			prevSignificant = '"'
			lastWordLen = 0
			for _, inner := range interpolations {
				out.WriteByte(';')
				lexJSInto(inner, out, literals, depth+1)
				out.WriteByte(';')
			}
		case c == '/' && regexAllowed(prevSignificant, string(lastWordBuf[:lastWordLen])):
			i = scanRegex(src, i)
			out.WriteByte('0')
			prevSignificant = '0'
			lastWordLen = 0
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				out.WriteString(decoded)
				if r, _ := utf8.DecodeRuneInString(decoded); unicode.IsLetter(r) || r == '$' || r == '_' {
					prevSignificant = 'a'
					appendWord(decoded)
				} else {
					prevSignificant = ' '
					lastWordLen = 0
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
					appendWord(src[i : i+size])
				} else {
					prevSignificant = ' '
					lastWordLen = 0
				}
			}
			i += size
		case isIdentByte(c):
			// Identifier run as one chunk: the per-byte
			// loop allocated a string per character for
			// the tracked word.
			j := i + 1
			for j < len(src) && isIdentByte(src[j]) {
				j++
			}
			out.WriteString(src[i:j])
			if lastWordLen <= 16 {
				keep := 17 - lastWordLen
				if keep > j-i {
					keep = j - i
				}
				lastWordLen += copy(lastWordBuf[lastWordLen:], src[i:i+keep])
			}
			prevSignificant = 'a'
			i = j
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			// Blank run: no lexer state changes.
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' ||
				src[j] == '\n' || src[j] == '\r' || src[j] == '\f' ||
				src[j] == '\v') {
				j++
			}
			out.WriteString(src[i:j])
			i = j
		default:
			out.WriteByte(c)
			prevSignificant = c
			lastWordLen = 0
			i++
		}
	}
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

func scanLiteralDepth(src string, i int, depth int) (string, bool, []string, int) {
	if depth > 100 {
		// Pathological nesting: consume one character
		// and report dynamic rather than recursing
		// until the stack or the clock gives out.
		return "", true, nil, i + 1
	}
	quote := src[i]
	specials := "`\\$"
	if quote == '\'' {
		specials = "'\\\n"
	} else if quote == '"' {
		specials = "\"\\\n"
	}
	// Fast path: no escape, newline or interpolation
	// before the close quote — the value is the raw
	// substring.
	rest := src[i+1:]
	if k := strings.IndexAny(rest, specials); k >= 0 && rest[k] == quote {
		return rest[:k], false, nil, i + 1 + k + 1
	}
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
		// Plain chunk up to the next special byte.
		k := strings.IndexAny(src[j:], specials)
		if k < 0 {
			value.WriteString(src[j:])
			j = len(src)
		} else if k == 0 {
			value.WriteByte(c) // lone '$' or trailing backslash
			j++
		} else {
			value.WriteString(src[j : j+k])
			j += k
		}
	}
	return value.String(), true, interpolations, j
}

// scanInterpolation returns the code inside a ${...}
// starting just after the brace, and the index past the
// matching close brace.
func scanInterpolationDepth(src string, i int, depth int) (string, int) {
	braceDepth := 1
	for j := i; j < len(src); j++ {
		switch src[j] {
		case '\'', '"', '`':
			_, _, _, next := scanLiteralDepth(src, j, depth+1)
			j = next - 1
		case '{':
			braceDepth++
		case '}':
			braceDepth--
			if braceDepth == 0 {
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
	if next < len(code) && code[next] != ',' && code[next] != ')' {
		return "", false
	}
	return value, true
}

func literalExpr(code string, pos int, literals []jsLiteral) (string, int, bool) {
	return literalExprDepth(code, pos, literals, 0)
}

func literalExprDepth(code string, pos int, literals []jsLiteral, depth int) (string, int, bool) {
	value, next, ok := literalPrimaryDepth(code, pos, literals, depth)
	if !ok {
		return "", pos, false
	}
	for {
		plus := skipSpace(code, next)
		if plus >= len(code) || code[plus] != '+' {
			return value, next, true
		}
		right, after, ok := literalPrimaryDepth(code, plus+1, literals, depth)
		if !ok {
			return "", pos, false
		}
		value += right
		next = after
	}
}

func literalPrimary(code string, pos int, literals []jsLiteral) (string, int, bool) {
	return literalPrimaryDepth(code, pos, literals, 0)
}

func literalPrimaryDepth(code string, pos int, literals []jsLiteral, depth int) (string, int, bool) {
	if depth > 100 {
		return "", pos, false
	}
	pos = skipSpace(code, pos)
	if pos >= len(code) {
		return "", pos, false
	}
	if code[pos] == '(' {
		value, next, ok := literalExprDepth(code, pos+1, literals, depth+1)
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

// optValue is one evaluated option value: a static string
// or the raw token text of a non-string literal.
type optValue struct {
	str   string
	isStr bool
	raw   string
}

// parseOptions evaluates the second argument's object
// literal as JavaScript would: last duplicate wins,
// nested objects do not leak, a spread of a literal
// object merges in order, and an unknown spread or
// computed key clears what came before it.
func parseOptions(window string, literals []jsLiteral) map[string]optValue {
	second, ok := argAt(window, 1)
	if !ok {
		return nil
	}
	return parseObjectLiteral(strings.TrimSpace(second), literals)
}

// argAt returns the n-th top-level comma-separated
// argument in window, respecting (), {} and []
// (strings are placeholders), without allocating a
// slice of every argument.
func argAt(window string, n int) (string, bool) {
	depth, arg, start := 0, 0, 0
	for i := 0; i < len(window); {
		j := strings.IndexAny(window[i:], "(){}[],")
		if j < 0 {
			break
		}
		i += j
		switch window[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		case ',':
			if depth == 0 {
				if arg == n {
					return window[start:i], true
				}
				arg++
				start = i + 1
			}
		}
		i++
	}
	if arg == n {
		return window[start:], true
	}
	return "", false
}

// forEachTopLevelEntry calls fn for each top-level
// comma-separated entry in s, without allocating a
// slice of entries.
func forEachTopLevelEntry(s string, fn func(entry string)) {
	depth, start := 0, 0
	for i := 0; i < len(s); {
		j := strings.IndexAny(s[i:], "(){}[],")
		if j < 0 {
			break
		}
		i += j
		switch s[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		case ',':
			if depth == 0 {
				fn(s[start:i])
				start = i + 1
			}
		}
		i++
	}
	fn(s[start:])
}

func parseObjectLiteral(s string, literals []jsLiteral) map[string]optValue {
	return parseObjectLiteralDepth(s, literals, 0)
}

func parseObjectLiteralDepth(s string, literals []jsLiteral, depth int) map[string]optValue {
	if depth > 100 {
		return map[string]optValue{}
	}
	out := make(map[string]optValue, 4)
	if !strings.HasPrefix(s, "{") {
		return out
	}
	end := matchingBrace(s, 0)
	if end < 0 || strings.TrimSpace(s[end+1:]) != "" {
		return out
	}
	forEachTopLevelEntry(s[1:end], func(entry string) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return
		}
		if strings.HasPrefix(entry, "...") {
			rest := strings.TrimSpace(entry[3:])
			if strings.HasPrefix(rest, "{") {
				for k, v := range parseObjectLiteralDepth(rest, literals, depth+1) {
					out[k] = v
				}
			} else {
				clear(out)
			}
			return
		}
		colon := topLevelIndex(entry, ':')
		if colon < 0 {
			// Shorthand {credentials}: value unknown.
			if isIdent(entry) {
				out[entry] = optValue{raw: "\x00unknown"}
			} else {
				clear(out)
			}
			return
		}
		key := strings.TrimSpace(entry[:colon])
		value := strings.TrimSpace(entry[colon+1:])
		name, ok := optionKey(key, literals)
		if !ok {
			clear(out)
			return
		}
		out[name] = optionValue(value, literals)
	})
	return out
}

func optionKey(key string, literals []jsLiteral) (string, bool) {
	if isIdent(key) {
		return key, true
	}
	if strings.HasPrefix(key, "[") && strings.HasSuffix(key, "]") {
		inner := key[1 : len(key)-1]
		if v, next, ok := literalExpr(inner, 0, literals); ok &&
			skipSpace(inner, next) == len(inner) {
			return v, true
		}
		return "", false
	}
	if strings.HasPrefix(key, "\x01") {
		if v, next, ok := literalPrimary(key, 0, literals); ok &&
			skipSpace(key, next) == len(key) {
			return v, true
		}
	}
	return "", false
}

func optionValue(value string, literals []jsLiteral) optValue {
	if v, next, ok := literalExpr(value, 0, literals); ok &&
		skipSpace(value, next) == len(value) {
		return optValue{str: v, isStr: true}
	}
	for i := 0; i < len(value); i++ {
		if value[i] <= ' ' || value[i] >= 0x80 {
			return optValue{raw: strings.Join(strings.Fields(value), "")}
		}
	}
	return optValue{raw: value}
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) || (i == 0 && s[i] >= '0' && s[i] <= '9') {
			return false
		}
	}
	return true
}

func topLevelIndex(s string, target byte) int {
	depth := 0
	for i := 0; i < len(s); {
		j := strings.IndexAny(s[i:], "(){}[]:")
		if j < 0 {
			return -1
		}
		i += j
		switch s[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		default:
			if s[i] == target && depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

func matchingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); {
		j := strings.IndexAny(s[i:], "{}")
		if j < 0 {
			return -1
		}
		i += j
		if s[i] == '{' {
			depth++
		} else {
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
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
		limit := openIdx + maxCallScan + 1
		if limit > len(s) {
			limit = len(s)
		}
		j := strings.IndexAny(s[i:limit], "()'\"`")
		if j < 0 {
			break
		}
		i += j
		switch s[i] {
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
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "/"
	}
	return templateOfURL(u)
}

func templateOfURL(u *url.URL) string {
	if u.Path == "" {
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
		if seg == "" {
			continue
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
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
