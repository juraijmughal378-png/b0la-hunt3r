// Package paymentguard inventories Payment Request API
// shapes in recorded HTML/JS bodies: new PaymentRequest
// constructions and the payment methods they advertise,
// plus the canMakePayment / hasEnrolledInstrument
// capability checks.
//
// Why it matters: PaymentRequest is where card data
// changes hands. A payment handler is a third party the
// browser hands the transaction to, so a cross-origin
// handler in the method list is a trust decision a
// reviewer should consciously approve — an unexpected
// handler is how a compromised page skims checkout. The
// legacy "basic-card" method makes the browser collect
// raw card numbers for the page itself, widening PCI
// scope compared with a tokenising handler. Browsers
// gate the API behind secure contexts, so the same code
// served over plain http is the loud shape: the page
// can be rewritten in transit, and any deployment that
// makes it work there inherits that risk.
//
// Verdicts:
//   - paymentguard_insecure_context (loud): a listed
//     shape on a page served over http:// (loopback
//     hosts excluded — browsers treat them as secure
//     contexts). The method category shape is preserved.
//   - paymentguard_cross_origin_handler (quiet): a
//     supportedMethods URL whose origin differs from
//     the page origin — a third-party payment handler.
//   - paymentguard_same_origin_handler (quiet): a
//     supportedMethods URL on the page origin.
//   - paymentguard_basic_card (quiet): the legacy
//     "basic-card" method — the page receives raw card
//     data from the browser sheet.
//   - paymentguard_construct (quiet): a PaymentRequest
//     whose method data this scan cannot classify
//     (dynamic or unrecognised literals).
//   - paymentguard_capability_check (quiet):
//     canMakePayment / hasEnrolledInstrument calls.
//
// Method category shapes are recorded; amounts,
// currencies, labels, handler hosts/URLs and every
// other payment detail never are — only the first
// (method-data) argument is inspected, and only the
// literals in a top-level supportedMethods value are
// judged as methods (wave 58: icon/note/data literals
// and comments beside a dynamic method previously
// invented basic-card / cross-origin verdicts). JS
// escape spellings a browser would run the same way
// ("basic\u002dcard", Payment\u0052equest, bracket and
// optional-call capability checks) classify the same;
// digit-suffixed, fullwidth and zero-width lookalikes
// do not. Signals, not findings: a cross-origin
// handler is usually the legitimate processor — a human
// confirms it is the expected one.
package paymentguard

import (
	"fmt"
	"hash/fnv"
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
	VerdictInsecureContext    = "paymentguard_insecure_context"
	VerdictCrossOriginHandler = "paymentguard_cross_origin_handler"
	VerdictSameOriginHandler  = "paymentguard_same_origin_handler"
	VerdictBasicCard          = "paymentguard_basic_card"
	VerdictConstruct          = "paymentguard_construct"
	VerdictCapabilityCheck    = "paymentguard_capability_check"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// maxConstructArgScan bounds the cumulative argument
// text inspected per body (wave 58). Thousands of
// unterminated constructs each scanning to the body end
// made the scan quadratic (~8s on a 228KiB body);
// constructs past the budget still count as hits, as
// unclassified constructs, without inspecting their
// arguments.
const maxConstructArgScan = 1 << 20

// maxMethodLiterals bounds the supportedMethods literals
// judged per construct.
const maxMethodLiterals = 64

// Entry is one aggregated paymentguard signal. Shapes
// carries category shapes only — never amounts, hosts
// or other payment details.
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

// Detail renders the human sentence for the entry. Every
// interpolated field is folded to a single line first
// (wave 58), so a hostile identity, method, template or
// shape cannot inject report lines or terminal escapes
// even in a hand-built entry.
func (e Entry) Detail() string {
	e = reviewCleanEntry(e)
	ids := make([]string, len(e.Identities))
	for i, id := range e.Identities {
		ids[i] = cleanDetail(id)
	}
	shapes := make([]string, len(e.Shapes))
	for i, shape := range e.Shapes {
		shapes[i] = cleanDetail(shape)
	}
	method := cleanDetail(e.Method)
	template := cleanDetail(e.Template)
	joinedIDs := strings.Join(ids, ", ")
	joinedShapes := strings.Join(shapes, ", ")
	switch e.Verdict {
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses the Payment Request API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets checkout run there inherits that risk; signal only: browsers normally block PaymentRequest outside secure contexts; fix if confirmed: serve checkout over https; %d hit(s), identities %s, statuses %v",
			method, template, joinedShapes, e.Hits, joinedIDs, e.Statuses)
	case VerdictCrossOriginHandler:
		return fmt.Sprintf("%s %s hands checkout to a cross-origin payment handler (%s) — a third party the browser gives the transaction to; signal only: this is usually the legitimate processor; fix if confirmed: remove any handler that is not the expected processor; %d hit(s), identities %s, statuses %v",
			method, template, joinedShapes, e.Hits, joinedIDs, e.Statuses)
	case VerdictSameOriginHandler:
		return fmt.Sprintf("%s %s advertises a same-origin payment handler (%s) — inventoried beside the cross-origin shape; %d hit(s), identities %s, statuses %v",
			method, template, joinedShapes, e.Hits, joinedIDs, e.Statuses)
	case VerdictBasicCard:
		return fmt.Sprintf("%s %s advertises the legacy basic-card payment method (%s) — the browser collects raw card numbers for the page itself, widening PCI scope; signal only: it may be a fallback beside a tokenising handler; fix if confirmed: prefer a tokenising payment handler; %d hit(s), identities %s, statuses %v",
			method, template, joinedShapes, e.Hits, joinedIDs, e.Statuses)
	case VerdictCapabilityCheck:
		return fmt.Sprintf("%s %s probes payment capability (%s) — inventoried beside the construction shapes; %d hit(s), identities %s, statuses %v",
			method, template, joinedShapes, e.Hits, joinedIDs, e.Statuses)
	case VerdictConstruct:
		return fmt.Sprintf("%s %s constructs a PaymentRequest (%s) whose method data this offline scan cannot classify — a reviewer traces which handlers it can hand checkout to; %d hit(s), identities %s, statuses %v",
			method, template, joinedShapes, e.Hits, joinedIDs, e.Statuses)
	default:
		return fmt.Sprintf("%s %s payment shape could not be judged from the recording; %d hit(s), identities %s, statuses %v",
			method, template, e.Hits, joinedIDs, e.Statuses)
	}
}

// cleanDetail folds control and format characters (line
// breaks, terminal escapes, bidi and zero-width
// controls) to spaces and collapses whitespace, so a
// field renders on one line. The result is length
// bounded.
func cleanDetail(value string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == utf8.RuneError {
			return ' '
		}
		return r
	}, value)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if utf8.RuneCountInString(cleaned) > 1024 {
		cleaned = string([]rune(cleaned)[:1024])
	}
	return cleaned
}

// normalizeMethod canonicalises a recorded method so
// padded or control/zero-width-split spellings (" get ",
// "GE\nT", "g\u200bet") aggregate with the plain form
// instead of splitting entries or injecting Detail
// lines (wave 58).
func normalizeMethod(method string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, method)
	return capDisplay(strings.ToUpper(cleaned), 64)
}

// normalizeIdentity canonicalises an identity label the
// same way: padding and internal whitespace runs
// (including line breaks) collapse and format characters
// drop, so " alice ", "al\u200bice" and "alice" are one
// identity. Case and emptiness still distinguish.
func normalizeIdentity(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r):
			return -1
		case unicode.IsControl(r):
			return ' '
		default:
			return r
		}
	}, label)
	return capDisplay(strings.Join(strings.Fields(cleaned), " "), 128)
}

// capDisplay bounds a stored field; the hash suffix
// keeps distinct over-long values distinct after
// truncation instead of merging them.
func capDisplay(s string, max int) string {
	if len(s) <= max {
		return s
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	cut := s[:max]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return fmt.Sprintf("%s~%08x", cut, h.Sum32())
}

// Analyze inventories Payment Request API shapes in
// served HTML/JS responses, loud first, then method,
// template and verdict.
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
		method := reviewMethod(ex.Method)
		if method == "" {
			// A recording with no method has no endpoint
			// to inventory; grouping it at "" would
			// fabricate a record.
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		lower := strings.ToLower(body)
		// The prefilter stays broad enough for escape
		// spellings (Payment\u0052equest carries neither
		// "paymentrequest" nor the plain capability
		// names); the scan regexes decide.
		interesting := false
		for _, needle := range []string{
			"payment", "ayment", "canmake", "anmake",
			"hasenrolled", "asenrolled", `\u`, `\x`,
		} {
			if strings.Contains(lower, needle) {
				interesting = true
				break
			}
		}
		if !interesting {
			continue
		}
		// Browsers strip tab/CR/LF from URLs and trim
		// surrounding padding before parsing.
		rawURL := perfReplacer1.
			Replace(strings.TrimSpace(ex.URL))
		page, err := url.Parse(rawURL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(rawURL)
		identity := reviewLabel(ex.IdentityLabel)
		add := func(verdict string, loud bool, shape string) {
			key := strings.Join([]string{reviewOriginKey(rawURL), method, template, verdict}, "\x00")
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
			if identity != "" {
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		return fmt.Sprintf("%v/%d/%v", out[i].Identities, out[i].Hits, out[i].Shapes) <
			fmt.Sprintf("%v/%d/%v", out[j].Identities, out[j].Hits, out[j].Shapes)
	})
	return out
}

// gapPattern matches the whitespace/comments JS allows
// between tokens (new/**/PaymentRequest). JS whitespace
// includes NBSP, BOM and the Unicode space separators,
// which RE2's \s does not cover (wave-O review).
const gapPattern = `(?:\s|\x{00a0}|\x{feff}|\x{1680}|` +
	`[\x{2000}-\x{200a}]|\x{2028}|\x{2029}|\x{202f}|` +
	`\x{205f}|\x{3000}|/\*(?:[^*]|\*[^/])*\*/)*`

// identifierPattern matches a JS identifier name in its
// plain spelling and with \uXXXX / \u{...} escapes for
// any letter — the spellings a browser resolves to the
// same identifier. With allowHex (inside a string
// literal) \xHH escapes match too.
func identifierPattern(name string, allowHex bool) string {
	var b strings.Builder
	for _, r := range name {
		hex := fmt.Sprintf("%x", r)
		var hexPat strings.Builder
		for _, h := range hex {
			if h >= 'a' && h <= 'f' {
				fmt.Fprintf(&hexPat, "[%c%c]", h, unicode.ToUpper(h))
			} else {
				hexPat.WriteRune(h)
			}
		}
		b.WriteString("(?:")
		b.WriteString(regexp.QuoteMeta(string(r)))
		// \u escape: exactly four hex digits in JS.
		b.WriteString(`|\\u`)
		b.WriteString(strings.Repeat("0", 4-len(hex)))
		b.WriteString(hexPat.String())
		b.WriteString(`|\\u\{0*`)
		b.WriteString(hexPat.String())
		b.WriteString(`\}`)
		if allowHex {
			b.WriteString(`|\\x`)
			b.WriteString(strings.Repeat("0", 2-len(hex)))
			b.WriteString(hexPat.String())
		}
		b.WriteString(")")
	}
	return b.String()
}

var (
	constructRe = regexp.MustCompile(
		`\bnew` + gapPattern +
			`(?:(?:window|globalThis|self)` + gapPattern + `\.` + gapPattern + `)?` +
			identifierPattern("PaymentRequest", false) + gapPattern + `\(` +
			`|\bnew` + gapPattern + `\(` + gapPattern +
			`(?:(?:window|globalThis|self)` + gapPattern + `\.` + gapPattern + `)?` +
			identifierPattern("PaymentRequest", false) + gapPattern + `\)` +
			gapPattern + `\(` +
			`|\bnew` + gapPattern +
			`(?:window|globalThis|self)` + gapPattern + `\[` + gapPattern +
			`(?:` + `"` + identifierPattern("PaymentRequest", true) + `"` +
			`|'` + identifierPattern("PaymentRequest", true) + `'` +
			"|`" + identifierPattern("PaymentRequest", true) + "`)" +
			gapPattern + `\]` + gapPattern + `\(`)
	capabilityRe = regexp.MustCompile(
		`\.` + gapPattern + `(` +
			identifierPattern("canMakePayment", false) + `|` +
			identifierPattern("hasEnrolledInstrument", false) + `)` +
			gapPattern + `(?:\?\.)?` + gapPattern + `\(`)
	capabilityBracketRe = regexp.MustCompile(
		`\[` + gapPattern +
			`(?:` + `"` + `(` + identifierPattern("canMakePayment", true) + `|` +
			identifierPattern("hasEnrolledInstrument", true) + `)"` +
			`|'` + `(` + identifierPattern("canMakePayment", true) + `|` +
			identifierPattern("hasEnrolledInstrument", true) + `)')` +
			gapPattern + `\]` + gapPattern + `(?:\?\.)?` + gapPattern + `\(`)
	supportedMethodsKeyRe = regexp.MustCompile(
		identifierPattern("supportedMethods", false) + gapPattern + `:`)
	supportedMethodsQuotedKeyRe = regexp.MustCompile(
		`(?:` + `"` + identifierPattern("supportedMethods", true) + `"` +
			`|'` + identifierPattern("supportedMethods", true) + `')` +
			gapPattern + `:`)
)

// canonicalCapability decodes the escape spelling a
// capability regex captured back to the plain name, or
// "" when it is neither capability.
func canonicalCapability(spelling string) string {
	decoded, ok := decodeJSString(spelling, '"')
	if !ok {
		return ""
	}
	if decoded == "canMakePayment" || decoded == "hasEnrolledInstrument" {
		return decoded
	}
	return ""
}

// scan inventories one body. add records one hit. On an
// insecure page every shape is loud instead of quiet —
// one judgement per category, shape preserved.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	body = normalize20261229b(body)
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	budget := maxConstructArgScan
	handleConstruct := func(argsStart int) {
		if budget <= 0 {
			// Past the argument-inspection budget the
			// construct still counts, unclassified.
			emit(VerdictConstruct, "PaymentRequest:construct")
			return
		}
		argsText := callArgs(body, argsStart)
		args := splitTopLevel(argsText)
		methodData := ""
		if len(args) > 0 {
			// Only the method-data argument is ever
			// inspected; the details argument (amounts,
			// labels) is never read.
			methodData = args[0]
		}
		budget -= 2*len(argsText) + 2*len(methodData)
		seen := map[string]bool{}
		for _, lit := range supportedMethodLiterals(methodData) {
			verdict, shape, ok := classifyMethod(lit, page)
			if !ok || seen[shape] {
				continue
			}
			seen[shape] = true
			emit(verdict, shape)
		}
		if len(seen) == 0 {
			emit(VerdictConstruct, "PaymentRequest:construct")
		}
	}
	for _, m := range constructRe.FindAllStringIndex(body, -1) {
		handleConstruct(m[1])
	}
	// 2026-12-29: new window['Payment'+'Request'](...) is
	// the same construction when the concatenation spells
	// exactly PaymentRequest.
	for _, m := range constructConcatRe29.FindAllStringSubmatchIndex(body, -1) {
		if name, ok := concatNameValue29(body[m[2]:m[3]]); ok &&
			name == "PaymentRequest" {
			handleConstruct(m[1])
		}
	}
	scanReflectConstructC(body, page, emit, &budget)
	for _, m := range capabilityRe.FindAllStringSubmatch(body, -1) {
		if name := canonicalCapability(m[1]); name != "" {
			emit(VerdictCapabilityCheck, "PaymentRequest:"+name)
		}
	}
	for _, m := range capabilityBracketRe.FindAllStringSubmatch(body, -1) {
		spelling := m[1]
		if spelling == "" {
			spelling = m[2]
		}
		if name := canonicalCapability(spelling); name != "" {
			emit(VerdictCapabilityCheck, "PaymentRequest:"+name)
		}
	}
	// 2026-12-29: pr['can'+'MakePayment']() spelling.
	for _, m := range capabilityConcatRe29.FindAllStringSubmatch(body, -1) {
		if name, ok := concatNameValue29(m[1]); ok {
			if canonical := canonicalCapability(name); canonical != "" {
				emit(VerdictCapabilityCheck, "PaymentRequest:"+canonical)
			}
		}
	}
}

// classifyMethod judges one supportedMethods literal.
// Only "basic-card" and absolute handler URLs are
// payment methods; every other literal (network names,
// data fields) is ignored. Method identifiers are
// case-sensitive and a zero-width/fullwidth spelling is
// a different, unknown method — never basic-card.
func classifyMethod(literal string, page *url.URL) (string, string, bool) {
	trimmed := strings.TrimSpace(literal)
	if trimmed == "basic-card" {
		return VerdictBasicCard, "PaymentRequest:basic-card", true
	}
	// The URL parser in a browser strips tab/CR/LF and
	// treats backslashes as slashes in special-scheme
	// URLs, so "https:\\pay.example\pay" is the handler
	// https://pay.example/pay.
	normalised := perfReplacer2.Replace(trimmed)
	u, err := url.Parse(normalised)
	if err != nil || u.Host == "" ||
		!(strings.EqualFold(u.Scheme, "http") ||
			strings.EqualFold(u.Scheme, "https")) {
		return "", "", false
	}
	if sameOrigin(u, page) {
		return VerdictSameOriginHandler,
			"PaymentRequest:same-origin-handler", true
	}
	return VerdictCrossOriginHandler,
		"PaymentRequest:cross-origin-handler", true
}

// sameOrigin compares scheme, host and effective port,
// with browser host spellings canonicalised: trailing
// dots, case, expanded IPv6 and leading-zero ports are
// the same origin (wave 58).
func sameOrigin(u, page *url.URL) bool {
	return strings.EqualFold(u.Scheme, page.Scheme) &&
		canonicalHost(u.Hostname()) == canonicalHost(page.Hostname()) &&
		effectivePort(u) == effectivePort(page)
}

func canonicalHost(host string) string {
	host = strings.TrimRight(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// the localhost domain (trailing dot included) and any
// loopback IP — the whole 127/8 range and ::1 in any
// spelling. Wave 58 pin change: 127.0.0.2 was pinned
// loud, but browsers treat 127/8 as loopback, so that
// loud verdict was a false positive.
func isLoopbackHost(host string) bool {
	return reviewLoopbackHost(host)
}

// supportedMethodLiterals returns the string literals in
// top-level supportedMethods values of a method-data
// fragment (wave 58). Literals elsewhere — icon URLs,
// notes, data fields, comments, a supportedMethods key
// nested inside data — are not payment methods and are
// never returned, so they can neither classify nor leak.
// A dynamic value (variable, template interpolation,
// concatenation with a non-literal) yields nothing.
func supportedMethodLiterals(fragment string) []string {
	masked := maskStringsAndComments(fragment)
	type keyMatch struct{ start, colon int }
	var keys []keyMatch
	for _, m := range supportedMethodsKeyRe.FindAllStringIndex(masked, -1) {
		// xsupportedMethods / _supportedMethods /
		// obj.supportedMethods are not the key.
		if m[0] > 0 {
			prev := masked[m[0]-1]
			if prev == '.' || prev == '_' || prev == '$' ||
				prev >= '0' && prev <= '9' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' {
				continue
			}
		}
		keys = append(keys, keyMatch{m[0], m[1] - 1})
	}
	for _, m := range supportedMethodsQuotedKeyRe.FindAllStringIndex(fragment, -1) {
		// The opening quote and the colon must be code,
		// not string/comment content (masked blank).
		if masked[m[0]] != fragment[m[0]] || masked[m[1]-1] != ':' {
			continue
		}
		keys = append(keys, keyMatch{m[0], m[1] - 1})
	}
	// 2026-12-29: computed key ['supportedMethods'] or
	// ['supported'+'Methods']; the bracket and colon must
	// be code, not string/comment content.
	for _, m := range computedKeyRe29.FindAllStringSubmatchIndex(fragment, -1) {
		if masked[m[0]] != '[' || masked[m[1]-1] != ':' {
			continue
		}
		if name, ok := concatNameValue29(fragment[m[2]:m[3]]); ok &&
			name == "supportedMethods" {
			keys = append(keys, keyMatch{m[0], m[1] - 1})
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].start < keys[j].start })

	out := []string{}
	depth := 0
	scanned := 0
	for _, key := range keys {
		for scanned < key.start && scanned < len(masked) {
			switch masked[scanned] {
			case '{':
				depth++
			case '}':
				depth--
			}
			scanned++
		}
		// Top-level method objects sit at brace depth 1
		// ([{supportedMethods: ...}] or a lone object);
		// a key nested in data sits deeper.
		if depth != 1 {
			continue
		}
		for _, lit := range parseMethodValue(fragment, key.colon+1, 0) {
			out = append(out, lit)
			if len(out) >= maxMethodLiterals {
				return out
			}
		}
	}
	return out
}

// parseMethodValue parses a supportedMethods value at
// pos: a string/template literal, a concatenation of
// literals, an array of those, or a parenthesised form.
// Anything dynamic yields nil.
func parseMethodValue(s string, pos, depth int) []string {
	if depth > 8 {
		return nil
	}
	pos = skipSpaceAndComments(s, pos)
	if pos >= len(s) {
		return nil
	}
	switch c := s[pos]; {
	case c == '"' || c == '\'' || c == '`' || c == '(':
		// A literal, optionally parenthesised, optionally
		// concatenated with further literal operands:
		// "basic-" + "ca" + "rd". Each operand is parsed
		// once, left to right; a non-literal operand makes
		// the whole value dynamic.
		value, end, ok := parseLiteralOperand(s, pos, depth)
		if !ok {
			return nil
		}
		for {
			next := skipSpaceAndComments(s, end)
			if next >= len(s) || s[next] != '+' {
				return []string{value}
			}
			operand, operandEnd, ok := parseLiteralOperand(s, next+1, depth)
			if !ok {
				return nil
			}
			value += operand
			end = operandEnd
		}
	case c == '[':
		end := scanBalanced(s, pos)
		inner := s[pos+1 : end]
		out := []string{}
		for _, part := range splitTopLevel(inner) {
			out = append(out, parseMethodValue(part, 0, depth+1)...)
			if len(out) >= maxMethodLiterals {
				return out[:maxMethodLiterals]
			}
		}
		return out
	default:
		return nil
	}
}

// parseLiteralOperand parses one concatenation operand at
// pos: a string/template literal or a parenthesised
// literal/concatenation. It returns the value and the
// index just past the operand.
func parseLiteralOperand(s string, pos, depth int) (string, int, bool) {
	if depth > 8 {
		return "", pos, false
	}
	pos = skipSpaceAndComments(s, pos)
	if pos >= len(s) {
		return "", pos, false
	}
	switch c := s[pos]; {
	case c == '"' || c == '\'' || c == '`':
		return parseStringLiteralAt(s, pos)
	case c == '(':
		end := scanBalanced(s, pos)
		values := parseMethodValue(s[pos+1:end], 0, depth+1)
		if len(values) != 1 {
			return "", pos, false
		}
		if end < len(s) {
			end++
		}
		return values[0], end, true
	default:
		return "", pos, false
	}
}

// parseStringLiteralAt decodes the JS string/template
// literal starting at pos, returning its value and the
// index just past it. A template interpolation makes the
// value dynamic: ok is false.
func parseStringLiteralAt(s string, pos int) (string, int, bool) {
	quote := s[pos]
	var end int
	if quote == '`' {
		end = skipTemplate(s, pos, 0)
	} else {
		end = skipQuoted(s, pos)
	}
	if end <= pos+1 || end > len(s) || s[end-1] != quote {
		return "", end, false
	}
	content := s[pos+1 : end-1]
	if quote == '`' && hasTemplateInterpolation(content) {
		return "", end, false
	}
	value, ok := decodeJSString(content, quote)
	return value, end, ok
}

func hasTemplateInterpolation(content string) bool {
	for i := 0; i+1 < len(content); i++ {
		if content[i] == '\\' {
			i++
			continue
		}
		if content[i] == '$' && content[i+1] == '{' {
			return true
		}
	}
	return false
}

// decodeJSString decodes JS string escape sequences the
// way a browser would: \uXXXX, \u{...}, \xHH, the
// single-letter escapes, legacy octal, line
// continuations, and any other escaped character as
// itself (\/, \\, \', \"). Invalid \u/\x spellings stay
// literal rather than inventing a value.
func decodeJSString(content string, quote byte) (string, bool) {
	if !strings.Contains(content, `\`) {
		return content, true
	}
	var b strings.Builder
	b.Grow(len(content))
	for i := 0; i < len(content); i++ {
		if content[i] != '\\' {
			b.WriteByte(content[i])
			continue
		}
		i++
		if i >= len(content) {
			b.WriteByte('\\')
			break
		}
		switch c := content[i]; {
		case c == 'n':
			b.WriteByte('\n')
		case c == 'r':
			b.WriteByte('\r')
		case c == 't':
			b.WriteByte('\t')
		case c == 'b':
			b.WriteByte('\b')
		case c == 'f':
			b.WriteByte('\f')
		case c == 'v':
			b.WriteByte('\v')
		case c == '\n':
			// Line continuation.
		case c == '\r':
			if i+1 < len(content) && content[i+1] == '\n' {
				i++
			}
		case c == 'x':
			if i+2 < len(content) && isHexDigit(content[i+1]) &&
				isHexDigit(content[i+2]) {
				b.WriteRune(rune(hexValue(content[i+1])<<4 |
					hexValue(content[i+2])))
				i += 2
			} else {
				b.WriteByte('x')
			}
		case c == 'u':
			r, consumed, ok := decodeUnicodeEscape(content[i:])
			if !ok {
				b.WriteByte('u')
				continue
			}
			i += consumed - 1
			// Combine a surrogate pair spelled as two
			// \u escapes.
			if r >= 0xD800 && r <= 0xDBFF && i+1 < len(content) &&
				content[i+1] == '\\' {
				if lo, loConsumed, loOK := decodeUnicodeEscape(content[i+2:]); loOK &&
					lo >= 0xDC00 && lo <= 0xDFFF {
					r = 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00)
					i += 1 + loConsumed
				}
			}
			if r > unicode.MaxRune || r >= 0xD800 && r <= 0xDFFF {
				r = utf8.RuneError
			}
			b.WriteRune(r)
		case c >= '0' && c <= '7':
			// Legacy octal escape: \0-\377 with the
			// JS digit-count rules.
			value := int(c - '0')
			digits := 1
			maxDigits := 2
			if c <= '3' {
				maxDigits = 3
			}
			for digits < maxDigits && i+1 < len(content) &&
				content[i+1] >= '0' && content[i+1] <= '7' {
				i++
				digits++
				value = value*8 + int(content[i]-'0')
			}
			b.WriteRune(rune(value))
		default:
			// \/, \\, \', \", \`, \$, and any other
			// escaped character stand for themselves.
			// A multi-byte rune after the backslash is
			// copied whole.
			if c < utf8.RuneSelf {
				b.WriteByte(c)
			} else {
				_, size := utf8.DecodeRuneInString(content[i:])
				b.WriteString(content[i : i+size])
				i += size - 1
			}
		}
	}
	return b.String(), true
}

// decodeUnicodeEscape decodes a \uXXXX or \u{...}
// escape at the start of s (s[0] is 'u'), returning the
// rune and bytes consumed from s.
func decodeUnicodeEscape(s string) (rune, int, bool) {
	if len(s) >= 2 && s[1] == '{' {
		end := strings.IndexByte(s, '}')
		if end < 3 || end > 10 {
			return 0, 0, false
		}
		value := 0
		for _, h := range []byte(s[2:end]) {
			if !isHexDigit(h) {
				return 0, 0, false
			}
			value = value<<4 | hexValue(h)
		}
		return rune(value), end + 1, true
	}
	if len(s) < 5 {
		return 0, 0, false
	}
	value := 0
	for _, h := range []byte(s[1:5]) {
		if !isHexDigit(h) {
			return 0, 0, false
		}
		value = value<<4 | hexValue(h)
	}
	return rune(value), 5, true
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}

// quotedLiterals returns the decoded string literals in
// a code fragment; literals inside comments/regexes and
// template interpolations are skipped.
func quotedLiterals(fragment string) []string {
	masked := maskStringsAndComments(fragment)
	out := []string{}
	for i := 0; i < len(fragment); i++ {
		c := fragment[i]
		if c != '"' && c != '\'' && c != '`' {
			continue
		}
		if masked[i] != c {
			continue
		}
		value, end, ok := parseStringLiteralAt(fragment, i)
		if end > i {
			i = end - 1
		}
		if ok {
			out = append(out, value)
		}
	}
	return out
}

// maskStringsAndComments returns a same-length copy of a
// JS fragment with string/template contents, comments
// and regex-literal contents blanked to spaces (newlines
// and quote delimiters preserved), so key/depth scans
// see code only.
func maskStringsAndComments(s string) string {
	out := []byte(s)
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '"' || c == '\'':
			end := skipQuoted(s, i)
			blank(i+1, end-1)
			i = end
		case c == '`':
			end := skipTemplate(s, i, 0)
			blank(i+1, end-1)
			i = end
		case c == '/' && i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '*'):
			end := skipComment(s, i)
			blank(i, end)
			i = end
		case c == '/' && isRegexStart(s, i):
			end := skipRegex(s, i)
			if end <= i+1 {
				i++
				continue
			}
			blank(i+1, end)
			i = end
		default:
			i++
		}
	}
	return string(out)
}

// skipQuoted returns the index just past a ' or "
// literal starting at pos (len(s) when unterminated),
// honouring backslash escapes.
func skipQuoted(s string, pos int) int {
	quote := s[pos]
	for i := pos + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case quote:
			return i + 1
		}
	}
	return len(s)
}

// skipTemplate returns the index just past a template
// literal starting at pos, honouring escapes and ${}
// interpolations with nested literals. Nesting past a
// small depth is treated as unterminated rather than
// recursing without bound on hostile input.
func skipTemplate(s string, pos, depth int) int {
	if depth > 64 {
		return len(s)
	}
	for i := pos + 1; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '`':
			return i + 1
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
			i += 2
			braces := 1
			for i < len(s) && braces > 0 {
				switch c := s[i]; {
				case c == '"' || c == '\'':
					i = skipQuoted(s, i)
				case c == '`':
					i = skipTemplate(s, i, depth+1)
				case c == '/' && i+1 < len(s) &&
					(s[i+1] == '/' || s[i+1] == '*'):
					i = skipComment(s, i)
				case c == '{':
					braces++
					i++
				case c == '}':
					braces--
					i++
				default:
					i++
				}
			}
			i-- // outer loop advances past the closing }
		}
	}
	return len(s)
}

// skipComment returns the index just past a // or /* */
// comment starting at pos.
func skipComment(s string, pos int) int {
	if s[pos+1] == '/' {
		if i := strings.IndexByte(s[pos:], '\n'); i >= 0 {
			return pos + i
		}
		return len(s)
	}
	if i := strings.Index(s[pos+2:], "*/"); i >= 0 {
		return pos + 2 + i + 2
	}
	return len(s)
}

// skipRegex returns the index just past a regex literal
// starting at pos (including flags), or pos+1 when the
// slash does not start a well-formed regex on this line.
func skipRegex(s string, pos int) int {
	inClass := false
	for i := pos + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '\n', '\r':
			return pos + 1
		case '/':
			if !inClass {
				j := i + 1
				for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
					j++
				}
				return j
			}
		}
	}
	return pos + 1
}

// isRegexStart reports whether a slash at pos can start
// a regex literal, judged by the previous significant
// token: after an identifier, number, string, ), ] or }
// a slash is division.
func isRegexStart(s string, pos int) bool {
	i := pos - 1
	for i >= 0 && (s[i] == ' ' || s[i] == '\t' ||
		s[i] == '\n' || s[i] == '\r') {
		i--
	}
	if i < 0 {
		return true
	}
	c := s[i]
	if c == ')' || c == ']' || c == '}' || c == '"' ||
		c == '\'' || c == '`' {
		return false
	}
	if c == '_' || c == '$' || c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		start := i
		for start >= 0 && (s[start] == '_' || s[start] == '$' ||
			s[start] >= '0' && s[start] <= '9' ||
			s[start] >= 'a' && s[start] <= 'z' ||
			s[start] >= 'A' && s[start] <= 'Z') {
			start--
		}
		switch s[start+1 : i+1] {
		case "return", "typeof", "case", "delete", "void",
			"in", "of", "new", "do", "else", "yield", "await":
			return true
		}
		return false
	}
	return true
}

// skipSpaceAndComments advances past whitespace and
// comments.
func skipSpaceAndComments(s string, pos int) int {
	for pos < len(s) {
		if s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' ||
			s[pos] == '\r' || s[pos] == '\v' || s[pos] == '\f' {
			pos++
			continue
		}
		if s[pos] == '/' && pos+1 < len(s) &&
			(s[pos+1] == '/' || s[pos+1] == '*') {
			pos = skipComment(s, pos)
			continue
		}
		break
	}
	return pos
}

// scanBalanced returns the index of the bracket matching
// the opener at pos (len(s) when unterminated), skipping
// strings, templates, comments and regex literals.
func scanBalanced(s string, pos int) int {
	depth := 0
	for i := pos; i < len(s); {
		switch c := s[i]; {
		case c == '"' || c == '\'':
			i = skipQuoted(s, i)
		case c == '`':
			i = skipTemplate(s, i, 0)
		case c == '/' && i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '*'):
			i = skipComment(s, i)
		case c == '/' && isRegexStart(s, i) && skipRegex(s, i) > i+1:
			i = skipRegex(s, i)
		case c == '(' || c == '[' || c == '{':
			depth++
			i++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth == 0 {
				return i
			}
			i++
		default:
			i++
		}
	}
	return len(s)
}

// callArgs returns the argument text of a call whose
// opening parenthesis ends at start, honouring quotes,
// comments, regex literals and nesting; unterminated
// calls run to the body end.
func callArgs(body string, start int) string {
	depth := 1
	for i := start; i < len(body); {
		switch c := body[i]; {
		case c == '"' || c == '\'':
			i = skipQuoted(body, i)
		case c == '`':
			i = skipTemplate(body, i, 0)
		case c == '/' && i+1 < len(body) &&
			(body[i+1] == '/' || body[i+1] == '*'):
			i = skipComment(body, i)
		case c == '/' && isRegexStart(body, i) && skipRegex(body, i) > i+1:
			i = skipRegex(body, i)
		case c == '(' || c == '[' || c == '{':
			depth++
			i++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth == 0 {
				return body[start:i]
			}
			i++
		default:
			i++
		}
	}
	return body[start:]
}

// splitTopLevel splits an argument list on commas that
// are not nested, quoted, commented or in a regex.
func splitTopLevel(args string) []string {
	if strings.TrimSpace(args) == "" {
		return nil
	}
	parts := []string{}
	depth := 0
	start := 0
	for i := 0; i < len(args); {
		switch c := args[i]; {
		case c == '"' || c == '\'':
			i = skipQuoted(args, i)
		case c == '`':
			i = skipTemplate(args, i, 0)
		case c == '/' && i+1 < len(args) &&
			(args[i+1] == '/' || args[i+1] == '*'):
			i = skipComment(args, i)
		case c == '/' && isRegexStart(args, i) && skipRegex(args, i) > i+1:
			i = skipRegex(args, i)
		case c == '(' || c == '[' || c == '{':
			depth++
			i++
		case c == ')' || c == ']' || c == '}':
			depth--
			i++
		case c == ',' && depth == 0:
			parts = append(parts, args[start:i])
			i++
			start = i
		default:
			i++
		}
	}
	return append(parts, args[start:])
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
// Segments are cleaned of control/format characters
// first (wave 58), grouped card/IBAN values fold to
// {id} instead of printing, and surviving segments are
// length bounded.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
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
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		switch {
		case isIDShaped(seg) || isPaymentIdentifierSegment(seg):
			parts = append(parts, "{id}")
		default:
			parts = append(parts, reviewSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// cleanSegment folds control characters to spaces, drops
// format characters (zero-width, bidi) and collapses
// whitespace in one path segment, so a percent-encoded
// newline or escape in a recorded URL cannot inject
// report lines through the template.
func cleanSegment(seg string) string {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r):
			return -1
		case unicode.IsControl(r) || r == utf8.RuneError:
			return ' '
		default:
			return r
		}
	}, seg)
	return strings.Join(strings.Fields(cleaned), " ")
}

var ibanSegmentRe = regexp.MustCompile(
	`^[A-Za-z]{2}[0-9]{2}[A-Za-z0-9]{11,30}$`)

// isPaymentIdentifierSegment reports whether a segment
// carries a grouped card number or an IBAN (wave 58):
// 13+ digits in one run allowing - . _ space separators
// (4111-1111-1111-1111, fullwidth digits included), or
// an IBAN shape with its grouping spaces/dashes removed.
// A date (2026-12-17, eight digits) is route structure
// and stays.
func isPaymentIdentifierSegment(seg string) bool {
	digits := 0
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9' || r >= '０' && r <= '９':
			digits++
			if digits >= 13 {
				return true
			}
		case r == '-' || r == '.' || r == '_' || r == ' ':
			// Grouping separator: the run continues.
		default:
			digits = 0
		}
	}
	compact := perfReplacer3.Replace(seg)
	return len(compact) >= 15 && len(compact) <= 34 &&
		ibanSegmentRe.MatchString(compact)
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
var perfReplacer2 = strings.NewReplacer("\t", "", "\r", "", "\n", "", `\`, "/")
var perfReplacer3 = strings.NewReplacer(" ", "", "-", "")
