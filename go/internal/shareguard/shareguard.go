// Package shareguard inventories Web Share shapes in recorded
// HTML/JS bodies: navigator.share.
//
// Why it matters: The share sheet can move page content — including URLs
// that may carry tokens — into other apps; a cross-origin
// share URL is a trust decision, and browsers gate the API
// behind secure contexts.
//
// Verdicts:
//   - shareguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - shareguard_share (quiet): navigator.share shape.
//   - shareguard_can_share (quiet): navigator.canShare shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package shareguard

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
	VerdictInsecureContext = "shareguard_insecure_context"
	VerdictShare           = "shareguard_share"
	VerdictCanShare        = "shareguard_can_share"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated shareguard signal. Shapes carries
// category shapes only — never values or URLs.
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
	// Hand-built entries get the same hygiene Analyze
	// applies (2026-12-26): secret-shaped fields redact,
	// duplicates and implausible statuses drop, negative
	// hits clamp, an unknown verdict claims nothing.
	scrub := func(items []string) []string {
		out := make([]string, 0, len(items))
		for _, item := range items {
			out = append(out, displayLabel(normalizeLabel(item)))
		}
		return dedupeReviewStrings(out)
	}
	ids := cleanDetailField(strings.Join(scrub(e.Identities), ", "), 512)
	shapeItems := make([]string, 0, len(e.Shapes))
	for _, shape := range e.Shapes {
		shapeItems = append(shapeItems, scrubReviewField(shape))
	}
	shapes := cleanDetailField(strings.Join(dedupeReviewStrings(shapeItems), ", "), 256)
	e.Method = cleanDetailField(scrubReviewField(e.Method), 64)
	e.Template = cleanDetailField(scrubReviewField(e.Template), 512)
	e.Hits = clampReviewHits(e.Hits)
	e.Statuses = cleanReviewStatuses(e.Statuses)
	if e.Verdict != VerdictInsecureContext && e.Verdict != VerdictShare &&
		e.Verdict != VerdictCanShare {
		return fmt.Sprintf("%s %s inventoried shape (%s) — unrecognised verdict, no claim made; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Web Share (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Web Share (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Web Share shapes in served responses,
// loud first, then method, template and verdict.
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
			method := displayMethod(normalizeMethod(ex.Method))
			// Origin-scoped grouping (review 2026-12-28):
			// hits/identities never pool across origins.
			key := strings.Join([]string{review28OriginKey(page), method, template, verdict}, "\x00")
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
			if label := displayLabel(normalizeLabel(ex.IdentityLabel)); label != "" {
				g.identities[label] = true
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

const navigatorQualifier = `(?:` + review28bFrameQualifier + `\s*\.\s*)*navigator`
const literalExpr = "(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)"

var placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert (wave 25).
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	// Cheap prefilter: every matchable shape carries a
	// needle (or a \u escape spelling one); bodies
	// without any cannot match, so skip the lex.
	lower := strings.ToLower(body)
	hit := false
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			hit = true
			break
		}
	}
	if !hit {
		return
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJSStringEvalE(snippet)
		scanCode(code, literals, emit)
	}
}

func literalName(literals []string, expr string) string {
	name := ""
	for _, p := range placeholderRe.FindAllStringSubmatch(expr, -1) {
		name += literalValue(literals, p[1])
	}
	return name
}

// boundaryBefore: not glued to a preceding identifier
// character or dot, so lookalikes (foo.navigator,
// mynavigator) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func boundaryAfter(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// parsePage: browsers percent-decode the host before
// resolving it; Go's parser rejects escapes there, so a
// host that only parses after decoding is decoded and
// re-parsed (decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
	// Browser URL spellings: tab/CR/LF are stripped
	// anywhere, leading C0/space is trimmed, and for
	// special schemes backslashes are separators and a
	// missing-slash authority (http:host/path,
	// http:///host/path) still names a host. Without
	// this, an http page spelled that way was skipped
	// entirely and its loud verdict never fired.
	raw = wsStripReplacer.Replace(raw)
	raw = strings.TrimLeft(raw, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	if i := strings.Index(raw, ":"); i > 0 {
		switch strings.ToLower(raw[:i]) {
		case "http", "https", "ws", "wss", "ftp":
			raw = strings.ReplaceAll(raw, `\`, "/")
		}
	}
	page, err := url.Parse(raw)
	if err == nil {
		if page.Opaque != "" {
			switch strings.ToLower(page.Scheme) {
			case "http", "https", "ws", "wss", "ftp":
				return url.Parse(strings.ToLower(page.Scheme) +
					"://" + page.Opaque)
			}
		}
		if page.Host == "" && page.Scheme != "" &&
			strings.HasPrefix(page.Path, "/") {
			switch strings.ToLower(page.Scheme) {
			case "http", "https", "ws", "wss", "ftp":
				if rest := strings.TrimLeft(page.Path, "/"); rest != "" {
					if reparsed, rerr := url.Parse(
						strings.ToLower(page.Scheme) + "://" + rest); rerr == nil &&
						reparsed.Host != "" {
						return reparsed, nil
					}
				}
			}
		}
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

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate, so a fullwidth/confusable spelling of a
// method, identity or secret aggregates and redacts as
// the plain form (the shadow module's rule).
func foldLookalike(r rune) rune {
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	if folded, ok := foldExtraLetter(r); ok {
		return folded
	}
	return r
}

func foldString(s string) string {
	return strings.Map(foldLookalike, s)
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

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines (or fake a
// second identity) into a rendered detail:
// control/format characters drop, commas and every
// unicode space fold to one ASCII space.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) {
			return -1
		}
		if unicode.IsSpace(r) || r == ',' || r == '|' || r == ';' {
			return ' '
		}
		return foldLookalike(r)
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops every
// whitespace/control/format character inside it, so
// padded spellings aggregate together.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || unicode.IsControl(r) ||
			unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) {
			return -1
		}
		return foldLookalike(r)
	}, method)
	return strings.ToUpper(method)
}

// secretPrefixes are credential shapes that must never
// print in a method, label or template, however glued.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

func containsSecretShape(s string) bool {
	if reviewSecretShape(s) {
		return true
	}
	s = foldString(s)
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
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

func capRunes(s string, cap int) string {
	if utf8.RuneCountInString(s) <= cap {
		return s
	}
	return string([]rune(s)[:cap]) + "…"
}

// displayMethod renders a normalised method for output:
// real methods are short letter/digit/hyphen tokens, so
// a credential-bearing or over-long "method" redacts
// instead of echoing the secret.
func displayMethod(method string) string {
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

// displayLabel renders an identity key for output: a
// token/email/secret/markup-shaped label is redacted
// and the length is bounded.
func displayLabel(key string) string {
	if strings.ContainsAny(key, "@<>\"'`") ||
		containsSecretShape(key) ||
		models.IsTokenPathSegment(key) {
		return "{redacted}"
	}
	return capRunes(key, 128)
}

// cleanDetailField renders a field safe for a one-line
// Detail sentence even when hand-built with hostile
// values: controls, format characters and markup
// punctuation escape visibly, length is bounded.
func cleanDetailField(s string, cap int) string {
	var b strings.Builder
	runes := 0
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		runes++
		if runes > cap {
			b.WriteString("…")
			break
		}
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString("�")
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '<' || r == '>' || r == '&':
			fmt.Fprintf(&b, `\u%04x`, r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isLoopbackHost: hosts browsers treat as secure
// contexts even over http: localhost/*.localhost
// (trailing dot included), any 127/8 or ::1 spelling,
// and inet_aton spellings (127.1, 0x7f000001,
// 2130706433) with browser bounds on each part.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(foldHost(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - 0xfee0
		case r == '。' || r == '｡':
			return '.'
		}
		return r
	}, host)
}

func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
		values[i] = n
	}
	if len(parts) == 1 {
		return values[0]>>24 == 127
	}
	return values[0] == 127
}

var (
	shareDirectRe  = regexp.MustCompile(navigatorQualifier + `\s*\.\s*(share|canShare)\s*(?:\.\s*(?:call|apply|bind)\s*)?\(`)
	shareTypeofRe  = regexp.MustCompile(`typeof\s*(?:\(\s*){0,2}` + navigatorQualifier + `\s*\.\s*(share|canShare)`)
	shareFeatureRe = regexp.MustCompile(`\(?\s*` + literalExpr + `\s*\)?\s+in\s+\(?\s*` + navigatorQualifier + `\b`)
	// Reflect.apply(navigator.share, …) and
	// Reflect.get(navigator, 'share') reach the same API
	// without a direct call spelling.
	shareReflectApplyRe = regexp.MustCompile(`Reflect\s*\.\s*apply\s*\(\s*` + navigatorQualifier + `\s*\.\s*(share|canShare)\b`)
	shareReflectGetRe   = regexp.MustCompile(`Reflect\s*\.\s*get\s*\(\s*` + navigatorQualifier + `\s*,\s*` + literalExpr + `\s*\)`)
	// (navigator.share)() — grouping parens around the
	// member, then the call. The opening paren anchors
	// it, so foo(navigator.share)() (calling foo's
	// return) does not count.
	shareParenCallRe = regexp.MustCompile(`\(\s*` + navigatorQualifier + `\s*\.\s*(share|canShare)\s*\)\s*\(`)
)

var qualifierNameRe = regexp.MustCompile(`\b(window|globalThis|self|top|parent|frames|opener|navigator)\b`)

var scanNeedles = []string{"share", "navigator", "nav", "sha", `\u`, `\x`, "&#", "%",
	"eval", "function", "settimeout", "setinterval", "import"}

func scanCode(code string, literals []string, emit func(verdict, shape string)) {
	shadowed := shadowedNames(code)
	// A match through a shadowed binding (let navigator,
	// a parameter named window, ...) is the page's own
	// object, not the platform API; a qualified global
	// still counts under a bare shadow and vice versa.
	qualifierOK := func(match string) bool {
		if strings.HasPrefix(match, "Reflect") && shadowed["Reflect"] {
			return false
		}
		// Only the first identifier is a binding; later
		// chain links are properties of the real global
		// (globalThis.window.navigator counts even under
		// a local `window`, and vice versa).
		if first := qualifierNameRe.FindString(match); first != "" {
			return !shadowed[first]
		}
		return !shadowed["navigator"]
	}
	emitMethod := func(name string) {
		if name == "canShare" {
			emit(VerdictCanShare, "navigator.canShare")
		} else if name == "share" {
			emit(VerdictShare, "navigator.share")
		}
	}
	for _, m := range shareDirectRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range shareParenCallRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range shareTypeofRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			qualifierOK(code[m[0]:m[1]]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range shareReflectApplyRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range shareReflectGetRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(literalName(literals, code[m[2]:m[3]]))
		}
	}
	for _, m := range shareFeatureRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(literalName(literals, code[m[2]:m[3]]))
		}
	}
}

// shadowedNames reports which of the global names the
// shapes rely on are locally bound in this snippet:
// declarations, destructuring declarations, function and
// arrow parameters, catch bindings and imports. The
// check is snippet-wide and conservative (a binding in
// an unrelated scope suppresses the bare name), because
// a false inventory entry is worse than a missed one.
var shadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{"navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener", "Reflect"} {
		for _, pat := range []string{
			`\b(?:const|let|var|class|function|import)\s*\*?\s*` + name + `\b`,
			`\b(?:const|let|var)\s*[\[{][^}\]]*\b` + name + `\b`,
			`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + name + `\b[^)]*\)`,
			`\([^)]*\b` + name + `\b[^)]*\)\s*=>`,
			`\b` + name + `\s*=>`,
			`\bcatch\s*\(\s*\{?\s*` + name + `\b`,
			`\bimport\s*\{[^}]*\b` + name + `\b`,
		} {
			out[name] = append(out[name], regexcache.MustCompile(pat))
		}
	}
	return out
}()

// methodParamRes match a class/object method whose
// parameter list binds the name: m(navigator) { ... }.
// The captured word is the method name; control-flow
// keywords (if (navigator) { ... }) are not methods.
var methodParamRes = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for _, name := range []string{"navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener", "Reflect"} {
		out[name] = regexcache.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\b` + name + `\b[^)]*\)\s*\{`)
	}
	return out
}()

var forBindingRes = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for _, name := range []string{"navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener", "Reflect"} {
		out[name] = regexcache.MustCompile(`\bfor\s+(?:await\s+)?\(\s*(?:` + name + `\s+(?:of|in)\b|[\[{][^}\]]*\b` + name + `\b)`)
	}
	return out
}()

func shadowedNames(code string) map[string]bool {
	out := map[string]bool{}
	for name, res := range shadowRes {
		for _, re := range res {
			if re.MatchString(code) {
				out[name] = true
				break
			}
		}
		if out[name] {
			continue
		}
		if forBindingRes[name].MatchString(code) {
			out[name] = true
			continue
		}
		for _, m := range methodParamRes[name].FindAllStringSubmatch(code, -1) {
			switch m[1] {
			case "if", "for", "while", "switch", "catch", "with", "function":
				continue
			}
			out[name] = true
			break
		}
	}
	return out
}

// credentialNames are colon-pair names whose value half
// is a credential, not route structure.
var credentialNames = map[string]bool{
	"user": true, "username": true, "root": true,
	"login": true, "password": true, "passwd": true,
	"pwd": true, "pass": true, "secret": true,
	"token": true, "auth": true, "apikey": true,
	"api-key": true, "credential": true,
	"credentials": true, "session": true, "sid": true,
	"bearer": true, "basic": true, "authorization": true,
}

// templateOf renders the page path as a bounded display
// template: ID-shaped segments fold to {id};
// token/secret/credential/markup/whitespace-bearing or
// over-long segments fold to {redacted} rather than
// echoing a value; backslashes are separators and dot
// segments resolve, as a browser reads the URL.
func templateOf(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	// Matrix parameters strip before unescaping, so an
	// encoded %3B stays inside its segment (and then
	// redacts) instead of truncating it.
	for _, rawSeg := range strings.Split(u.EscapedPath(), "/") {
		if i := strings.Index(rawSeg, ";"); i >= 0 {
			rawSeg = rawSeg[:i]
		}
		seg, uerr := url.PathUnescape(rawSeg)
		if uerr != nil {
			seg = rawSeg
		}
		for _, seg := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '/' || r == '\\'
		}) {
			if seg == "" || seg == "." {
				continue
			}
			if seg == ".." {
				if len(parts) > 0 {
					parts = parts[:len(parts)-1]
				}
				continue
			}
			parts = append(parts, displaySegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	shown := parts
	if len(shown) > 32 {
		shown = shown[:32]
	}
	template := "/" + strings.Join(shown, "/")
	if len(parts) > 32 {
		template += "/…"
	}
	return capRunes(template, 512)
}

func displaySegment(seg string) string {
	if isDottedVersion(seg) {
		return seg
	}
	if !utf8.ValidString(seg) || containsSecretShape(seg) ||
		models.IsTokenPathSegment(seg) {
		return "{redacted}"
	}
	for _, r := range seg {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return "{redacted}"
		}
	}
	if name, value, ok := strings.Cut(seg, ":"); ok &&
		value != "" && credentialNames[strings.ToLower(foldString(name))] {
		return "{redacted}"
	}
	if isIDShaped(seg) {
		return "{id}"
	}
	if folded := models.FoldPathSegment(seg); folded != seg {
		return folded
	}
	if len(seg) > 64 || strings.ContainsAny(seg, "=;@<>\"'`?#%") {
		return "{redacted}"
	}
	return seg
}

// isIDShaped and helpers mirror the shadow module's
// ID-shape rules, so a template here folds the same
// values (usr_123, dates, SSNs, ~user, MACs, 0x-hex,
// filename/name=value spellings) instead of printing
// them, while route-word lookalikes (v2, utf-8,
// step-1, report.json, 1.2.3, en:us) stay structure.
var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^[+-]?\d+$`)
)

func isIDShaped(segment string) bool {
	return isIDShapedDepth(segment, 0)
}

func isIDShapedDepth(segment string, depth int) bool {
	if segment == "" || depth > 3 || isDottedVersion(segment) {
		return false
	}
	// A fullwidth/confusable spelling of an ID shape
	// (１２３-４５-６７８９, ｓｋ-…) is judged as the
	// ASCII shape it imitates; the display keeps the
	// original only when the folded form is a route word.
	if folded := foldString(segment); folded != segment &&
		isIDShapedDepth(folded, depth+1) {
		return true
	}
	if numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) ||
		models.IsOpaqueIDSegment(segment) {
		return true
	}
	// Bracket-wrapped spellings: {uuid}, [123456].
	if len(segment) >= 3 {
		pairs := map[byte]byte{'{': '}', '[': ']', '(': ')', '<': '>'}
		if close, ok := pairs[segment[0]]; ok &&
			segment[len(segment)-1] == close &&
			isIDShapedDepth(segment[1:len(segment)-1], depth+1) {
			return true
		}
	}
	// 0x-hex.
	if len(segment) >= 6 && segment[0] == '0' &&
		(segment[1] == 'x' || segment[1] == 'X') && isHexString(segment[2:]) {
		return true
	}
	// ~user account segments.
	if len(segment) >= 3 && segment[0] == '~' &&
		strings.IndexFunc(segment[1:], func(r rune) bool {
			return !isAlnumByte(byte(r)) && r != '.' && r != '-' && r != '_'
		}) < 0 {
		return true
	}
	// name=value: the value half is the identifier.
	if name, value, ok := strings.Cut(segment, "="); ok &&
		name != "" && value != "" &&
		(isIDShapedDepth(value, depth+1) ||
			models.IsTokenPathSegment(value)) &&
		(isIDName(name) || len(value) >= 4) {
		return true
	}
	// Filename-suffixed ID: 123456.json, <uuid>.json.
	if dot := strings.LastIndex(segment, "."); dot > 0 {
		ext := segment[dot+1:]
		if len(ext) >= 1 && len(ext) <= 5 && isAlnumString(ext) &&
			isIDShapedDepth(segment[:dot], depth+1) {
			return true
		}
	}
	if isDigitGroupID(segment) || isColonGroupID(segment) {
		return true
	}
	// Short separator ID below the opaque length floor:
	// usr_123, id-1234. A digit run of 3+ is required, so
	// utf-8 and step-1 stay route words. (sha-256 folds;
	// shape alone cannot tell it from usr-123, and the
	// inventory errs toward not printing a value.)
	if len(segment) >= 6 {
		hasLetter, hasSep := false, false
		run, maxRun := 0, 0
		for i := 0; i < len(segment); i++ {
			switch c := segment[i]; {
			case c >= '0' && c <= '9':
				run++
				if run > maxRun {
					maxRun = run
				}
			case isAlphaByte(c):
				hasLetter, run = true, 0
			case c == '-' || c == '_':
				hasSep, run = true, 0
			default:
				return false
			}
		}
		if hasLetter && hasSep && maxRun >= 3 {
			return true
		}
	}
	return false
}

func isAlphaByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isAlnumString(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) {
			return false
		}
	}
	return s != ""
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
			c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

// isIDName reports whether a name=value name names an ID:
// id, *_id, *-id, camelCase *Id/*ID. "valid" is not one.
func isIDName(name string) bool {
	lowered := strings.ToLower(name)
	return lowered == "id" || strings.HasSuffix(lowered, "_id") ||
		strings.HasSuffix(lowered, "-id") ||
		strings.HasSuffix(name, "Id") && len(name) > 2 ||
		strings.HasSuffix(name, "ID") && len(name) > 2
}

// isDigitGroupID: digit groups joined by separators —
// 123-45-6789, 4111-1111-1111-1111, 2026-12-17,
// +1-555-123-4567, 1,234,567, 12:30:45, 192.168.1.1.
// A purely dotted short form is a version (1.2.3,
// 10.20), not a value: dotted folds only as an IPv4
// shape (4 groups) or with a 4+-digit group (a date).
func isDigitGroupID(segment string) bool {
	s := strings.TrimPrefix(segment, "+")
	digits, seps := 0, 0
	dottedOnly := true
	groups := []int{}
	group := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
			group++
		case c == '-' || c == '_' || c == ',' || c == ':' || c == '.':
			if group == 0 {
				return false // leading or doubled separator
			}
			groups = append(groups, group)
			group = 0
			seps++
			if c != '.' {
				dottedOnly = false
			}
		default:
			return false
		}
	}
	if group == 0 || seps == 0 || digits < 4 {
		return false
	}
	groups = append(groups, group)
	if dottedOnly {
		if len(groups) >= 4 {
			return true
		}
		for _, g := range groups {
			if g >= 4 {
				return true
			}
		}
		return false
	}
	return true
}

// isColonGroupID: colon-joined identifier groups — a MAC
// (aa:bb:cc:dd:ee:ff), urn:uuid:<uuid>, isbn:978….
// Plain word pairs (en:us) stay structure.
func isColonGroupID(segment string) bool {
	if !strings.Contains(segment, ":") {
		return false
	}
	parts := strings.Split(segment, ":")
	digits := 0
	allHexPairs := len(parts) >= 3
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if c >= '0' && c <= '9' {
				digits++
			} else if !isAlphaByte(c) && c != '-' {
				return false
			}
		}
		if len(part) > 4 || !isHexString(part) {
			allHexPairs = false
		}
	}
	return digits >= 4 || allHexPairs
}

// isDottedVersion reports whether a segment is a version
// spelling (1.2.3, v1.2) rather than a value. The shared
// opaque rule folds dotted digit weight, so the version
// shape is carved out before it — and before
// models.FoldPathSegment, which applies the same rule.
// Four groups stay an IPv4-shaped value, and a 4+-digit
// group stays a date-shaped one.
func isDottedVersion(segment string) bool {
	s := strings.TrimPrefix(strings.TrimPrefix(segment, "v"), "V")
	groups := strings.Split(s, ".")
	if len(groups) < 2 || len(groups) > 3 {
		return false
	}
	for _, group := range groups {
		if len(group) == 0 || len(group) > 3 {
			return false
		}
		for i := 0; i < len(group); i++ {
			if group[i] < '0' || group[i] > '9' {
				return false
			}
		}
	}
	return true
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
