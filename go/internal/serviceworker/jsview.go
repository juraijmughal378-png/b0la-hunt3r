package serviceworker

import (
	"fmt"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// Hardening wave 8 (2026-12-16) JS surface, shared in shape
// with the other JS guards: comments are blanked, identifier
// unicode escapes are decoded and unicode whitespace is
// folded, so the scan sees the code a JS engine runs.
// String literals are copied verbatim (literal parsers decode
// their escapes); code quoted inside a string is therefore
// still counted, as in earlier waves.

// codeView returns the body with JS/HTML comments and regex
// literals replaced by a space, identifier unicode escapes
// decoded and unicode whitespace folded to a plain space.
func codeView(body string) string {
	var b strings.Builder
	b.Grow(len(body))
	prev := byte(0) // last significant byte emitted
	// prevWord is the last identifier word (for
	// regex-after-keyword: return /re/ is a regex, not
	// division); property names after a dot never set it.
	prevWord := ""
	inWord := false
	afterDot := false
	// run tracks a run of adjacent + or - so x++ / y is
	// division while x + /re/ and x+++ /re/ are regexes.
	runChar := byte(0)
	runLen := 0
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			for i < len(body) && body[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			inWord, runLen = false, 0
		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				i = len(body)
			} else {
				i += 2 + end + 2
			}
			b.WriteByte(' ')
			inWord, runLen = false, 0
		case c == '<' && strings.HasPrefix(body[i:], "<!--"):
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				i = len(body)
			} else {
				i += 4 + end + 3
			}
			b.WriteByte(' ')
			inWord, runLen = false, 0
		case c == '\'' || c == '"' || c == '`':
			quote := c
			b.WriteByte(c)
			i++
			for i < len(body) {
				b.WriteByte(body[i])
				if body[i] == '\\' && i+1 < len(body) {
					b.WriteByte(body[i+1])
					i += 2
					continue
				}
				if body[i] == quote {
					i++
					break
				}
				if quote != '`' && body[i] == '\n' {
					i++
					break
				}
				i++
			}
			prev, prevWord, inWord, afterDot, runLen = '"', "", false, false, 0
		case c == '/' && (regexAllowed(prev) || regexAfterKeyword(prevWord)):
			i = scanRegex(body, i)
			b.WriteByte('0')
			prev, prevWord, inWord, afterDot, runLen = '0', "", false, false, 0
		case c == '\\' && i+1 < len(body) && body[i+1] == 'u':
			if r, n, ok := decodeUnicodeEscape(body[i:]); ok &&
				(r == '$' || r == '_' || r >= 0x80 ||
					('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
					('0' <= r && r <= '9')) {
				b.WriteRune(r)
				i += n
				prev = 'a'
				if r < 0x80 && !afterDot {
					if inWord {
						if len(prevWord) < 16 {
							prevWord += string(r)
						}
					} else {
						prevWord, inWord = string(r), true
					}
				} else if r >= 0x80 {
					prevWord, inWord = "", true
				}
				runLen = 0
			} else {
				b.WriteByte(c)
				i++
				prev, prevWord, inWord, runLen = c, "", false, 0
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(body[i:])
			if isJSWhitespace(r) {
				b.WriteByte(' ')
				inWord, runLen = false, 0
			} else {
				b.WriteString(body[i : i+size])
				prev, prevWord, inWord, runLen = 'a', "", true, 0
			}
			i += size
		case c == '\v' || c == '\f':
			// JS whitespace Go's \s does not fully cover.
			b.WriteByte(' ')
			inWord, runLen = false, 0
			i++
		default:
			b.WriteByte(c)
			switch {
			case c == ' ' || c == '\t' || c == '\n' || c == '\r':
				inWord, runLen = false, 0
			case c == '$' || c == '_' ||
				('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
				('0' <= c && c <= '9'):
				prev = c
				if afterDot {
					prevWord, inWord = "", true
				} else if inWord {
					// Cap the tracked word: only keyword
					// length matters, and appending to a
					// body-length identifier is quadratic.
					if len(prevWord) < 16 {
						prevWord += string(c)
					}
				} else {
					prevWord, inWord = string(c), true
				}
				runLen = 0
			case c == '+' || c == '-':
				if runChar == c {
					runLen++
				} else {
					runChar, runLen = c, 1
				}
				if runLen == 2 {
					prev = 'a' // ++/-- yields a value: / is division
				} else {
					prev = c
				}
				prevWord, inWord, afterDot = "", false, false
			default:
				prev = c
				prevWord, inWord, runLen = "", false, 0
				afterDot = c == '.'
			}
			i++
		}
	}
	return b.String()
}

// regexAfterKeyword reports whether a slash after this
// word starts a regex literal, not division (return /re/).
// Property names after a dot never reach here as words.
func regexAfterKeyword(word string) bool {
	switch word {
	case "return", "typeof", "case", "delete", "void", "in",
		"instanceof", "new", "yield", "await", "else", "do",
		"throw", "of":
		return true
	}
	return false
}

func isJSWhitespace(r rune) bool {
	switch r {
	case '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f',
		'\u205f', '\u3000', '\ufeff':
		return true
	}
	return r >= '\u2000' && r <= '\u200a'
}

// regexAllowed reports whether a / at this point can start a
// regex literal rather than division, by the previous
// significant byte.
func regexAllowed(prev byte) bool {
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';',
		'+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	return false
}

func scanRegex(s string, i int) int {
	inClass := false
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				return j + 1
			}
		case '\n':
			return j
		}
	}
	return len(s)
}

// decodeUnicodeEscape decodes a \uXXXX or \u{...} escape at
// the start of s, returning the rune and bytes used.
func decodeUnicodeEscape(s string) (rune, int, bool) {
	if len(s) >= 6 && s[2] != '{' {
		v := 0
		for _, c := range s[2:6] {
			d, ok := hexDigit(byte(c))
			if !ok {
				return 0, 0, false
			}
			v = v*16 + d
		}
		return rune(v), 6, true
	}
	if len(s) >= 5 && s[2] == '{' {
		end := strings.IndexByte(s, '}')
		if end < 0 || end > 10 {
			return 0, 0, false
		}
		v := 0
		for _, c := range s[3:end] {
			d, ok := hexDigit(byte(c))
			if !ok {
				return 0, 0, false
			}
			v = v*16 + d
		}
		if v > 0x10FFFF {
			return 0, 0, false
		}
		return rune(v), end + 1, true
	}
	return 0, 0, false
}

func hexDigit(c byte) (int, bool) {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0'), true
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10, true
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// precededByMember reports whether the match at start is a
// member of some other object (foo.X, $X, foo?.X) rather than
// the global name it spells.
func precededByMember(body string, start int) bool {
	for start > 0 && (body[start-1] == ' ' || body[start-1] == '\t') {
		start--
	}
	if start == 0 {
		return false
	}
	c := body[start-1]
	return c == '.' || c == ']' || c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// maxLiteralScan bounds one string literal's scan so many
// unterminated literals cannot make parsing quadratic.
const maxLiteralScan = 65536

// parseJSString reads a JS string literal at or after i
// (skipping whitespace), decoding escapes as a JS engine
// does. A template literal containing ${ is dynamic and
// rejected, as is any non-literal. Returns the value and the
// index just past the closing quote.
func parseJSString(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
		s[i] == '\r' || s[i] == '\f' || s[i] == '\v') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	quote := s[i]
	i++
	start := i
	var b strings.Builder
	for i < len(s) && i-start <= maxLiteralScan {
		c := s[i]
		if c == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", i, false
		}
		if quote != '`' && (c == '\n' || c == '\r') {
			return "", i, false
		}
		if c == '\\' && i+1 < len(s) {
			decoded, next := decodeJSEscape(s, i)
			b.WriteString(decoded)
			i = next
			continue
		}
		b.WriteByte(c)
		i++
	}
	return "", i, false
}

// parseLiteralConcat reads a literal, joining literal +
// literal concatenations into the value a browser uses. A
// literal glued to a dynamic part is rejected: the dynamic
// part can change the meaning (an @authority, a path), so
// the prefix alone is never guessed.
func parseLiteralConcat(s string, i int) (string, int, bool) {
	value, end, ok := parseJSString(s, i)
	if !ok {
		return "", end, false
	}
	// Bound the joined value: a script/scope URL beyond
	// this is not inventoried, and unbounded joining of
	// many small literals would copy quadratically.
	const maxConcatValue = 16384
	if len(value) > maxConcatValue {
		return "", end, false
	}
	var joined strings.Builder
	joined.WriteString(value)
	total := len(value)
	for {
		j := end
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' ||
			s[j] == '\r' || s[j] == '\f' || s[j] == '\v') {
			j++
		}
		if j >= len(s) || s[j] != '+' {
			return joined.String(), end, true
		}
		next, nextEnd, ok := parseJSString(s, j+1)
		if !ok {
			return "", end, false
		}
		if total+len(next) > maxConcatValue {
			return "", nextEnd, false
		}
		joined.WriteString(next)
		total += len(next)
		end = nextEnd
	}
}

func decodeJSEscape(s string, i int) (string, int) {
	c := s[i+1]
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
		if i+2 < len(s) && s[i+2] == '\n' {
			return "", i + 3
		}
		return "", i + 2
	case 'x':
		if i+3 < len(s) {
			hi, ok1 := hexDigit(s[i+2])
			lo, ok2 := hexDigit(s[i+3])
			if ok1 && ok2 {
				return string(rune(hi*16 + lo)), i + 4
			}
		}
	case 'u':
		if r, n, ok := decodeUnicodeEscape(s[i:]); ok {
			return string(r), i + n
		}
	default:
		if c >= '0' && c <= '7' {
			v := int(c - '0')
			j := i + 2
			for j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '7' {
				v = v*8 + int(s[j]-'0')
				j++
			}
			return string(rune(v)), j
		}
	}
	return string(c), i + 2
}

// canonicalHost folds a host the way a browser's origin
// comparison does: case, a trailing dot, IPv6 spelling and
// WHATWG IPv4 spellings (127.1, 0x7f000001, 0177.0.0.1).
func canonicalHost(host string) string {
	// Browser host parsing (UTS-46) folds fullwidth ASCII
	// and ideographic/fullwidth dots before resolving:
	// ｌocalhost and app。test are localhost/app.test.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
	host = strings.ToLower(strings.Trim(host, "[]"))
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if v4, ok := whatwgIPv4(host); ok {
		return v4
	}
	// IDNA: xn-- labels decode to their unicode
	// spelling (review 2026-12-28).
	return review28DecodeHost(host)
}

// whatwgIPv4 parses the WHATWG IPv4 forms: 1-4 dot parts in
// decimal, octal (leading 0) or hex (0x), the last part
// covering the remaining bytes.
func whatwgIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		v, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = v
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := last
	for i := 0; i < len(nums)-1; i++ {
		addr += nums[i] << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		addr>>24&0xff, addr>>16&0xff, addr>>8&0xff, addr&0xff), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	if len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X") {
		base, digits = 16, part[2:]
		if digits == "" {
			return 0, true
		}
	} else if len(part) >= 2 && part[0] == '0' {
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// isLoopbackCanonical reports whether a canonical host is a
// loopback browsers treat as a secure context: localhost and
// its subdomains, the whole 127/8 range, and ::1.
func isLoopbackCanonical(host string) bool {
	host = canonicalHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil && ip.To4()[0] == 127
}

// canonicalHostPort is canonicalHost plus the port, with a
// scheme-default port (including leading-zero spellings)
// folded away, so app.test and app.test:0443 compare equal
// on https while app.test:8443 does not.
func canonicalHostPort(u *url.URL) string {
	host := canonicalHost(u.Hostname())
	port := u.Port()
	if port == "" {
		return host
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return host + ":" + port
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "https" || scheme == "wss") && n == 443 ||
		(scheme == "http" || scheme == "ws") && n == 80 {
		return host
	}
	return host + ":" + strconv.Itoa(n)
}

// cleanURLRef applies browser URL cleanup to a literal
// reference: leading/trailing C0 controls and spaces strip,
// tab/LF/CR are removed anywhere, and backslashes are
// slashes for the special schemes these guards judge.
func cleanURLRef(ref string) string {
	ref = strings.Trim(ref, " \x00\x01\x02\x03\x04\x05\x06\x07\x08"+
		"\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19"+
		"\x1a\x1b\x1c\x1d\x1e\x1f")
	ref = wsStripReplacer.Replace(ref)
	ref = strings.ReplaceAll(ref, "\\", "/")
	// WHATWG special-scheme parsing ignores any number of
	// slashes before the authority: https:/host, https:///host
	// and ////host all name host as the authority.
	lower := strings.ToLower(ref)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			rest := ref[len(scheme):]
			if strings.HasPrefix(rest, "/") {
				return scheme + "//" + strings.TrimLeft(rest, "/")
			}
			return ref
		}
	}
	if strings.HasPrefix(ref, "//") {
		return "//" + strings.TrimLeft(ref, "/")
	}
	return ref
}

// normalizeBracketConcat joins bracket literal member
// access (['service'+'Worker'], ['service\u0057orker'],
// [`serviceWorker`]) into the single literal member a JS
// engine reads. Only member position (after an identifier,
// ), ], } or ?.) is rewritten, so array literals and
// computed keys keep their spelling; total literal
// scanning per pass is budgeted so adversarial escaped
// quotes cannot make it quadratic.
func normalizeBracketConcat(body string) string {
	for pass := 0; pass < 8; pass++ {
		var b strings.Builder
		changed := false
		scanned := 0
		for i := 0; i < len(body); {
			if body[i] == '[' && bracketMemberContext(body, i) {
				joined, end, ok, work := bracketConcatAt(body, i)
				scanned += work
				if scanned > 8*len(body)+65536 {
					return body
				}
				if ok {
					repl := "['" + joined + "']"
					if repl != body[i:end] {
						changed = true
					}
					b.WriteString(repl)
					i = end
					continue
				}
			}
			b.WriteByte(body[i])
			i++
		}
		body = b.String()
		if !changed {
			return body
		}
	}
	return body
}

// bracketMemberContext reports whether the [ at i is in
// member position rather than starting an array literal.
func bracketMemberContext(body string, i int) bool {
	for i > 0 && (body[i-1] == ' ' || body[i-1] == '\t' ||
		body[i-1] == '\n' || body[i-1] == '\r') {
		i--
	}
	if i == 0 {
		return false
	}
	c := body[i-1]
	return c == ')' || c == ']' || c == '}' || c == '.' ||
		c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// bracketConcatAt reads ['a'+'b'] (or a single literal) at
// i, returning the joined identifier, the index past ']'
// and the bytes scanned trying.
func bracketConcatAt(s string, i int) (string, int, bool, int) {
	j := i + 1
	skip := func() {
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' ||
			s[j] == '\n' || s[j] == '\r') {
			j++
		}
	}
	skip()
	part, end, ok := parseJSString(s, j)
	if !ok || part == "" {
		return "", 0, false, max(end, j) - i
	}
	joined, j := part, end
	for {
		skip()
		if j >= len(s) || s[j] != '+' {
			break
		}
		part, end, ok = parseJSString(s, j+1)
		if !ok {
			return "", 0, false, max(end, j) - i
		}
		joined += part
		if len(joined) > 128 {
			return "", 0, false, end - i
		}
		j = end
	}
	skip()
	if j >= len(s) || s[j] != ']' {
		return "", 0, false, j - i
	}
	for k, r := range joined {
		if !(r == '$' || r == '_' || r >= 'a' && r <= 'z' ||
			r >= 'A' && r <= 'Z' || k > 0 && r >= '0' && r <= '9') {
			return "", 0, false, j + 1 - i
		}
	}
	return joined, j + 1, true, j + 1 - i
}

var navigatorShadowRe = regexp.MustCompile(
	`(?:\bfunction\s*[A-Za-z_$][\w$]*\s*\([^)]*\bnavigator\b` +
		`|\bfunction\s*\([^)]*\bnavigator\b` +
		`|\((?:[^)]*,\s*)?navigator\s*(?:,[^)]*)?\)\s*=>` +
		`|\bnavigator\s*=>` +
		`|\b(?:var|let|const|class)\s+navigator\b` +
		`|\bcatch\s*\(\s*navigator\b` +
		`|\bimport\s+navigator\b)`)

// navigatorShadowed reports whether the snippet declares
// its own navigator (parameter, variable, class, import),
// in which case bare navigator is not the platform API.
// Snippet-wide and scope-blind by design: prefer a missed
// quiet signal over a loud false positive; qualified
// window.navigator spellings still count.
func navigatorShadowed(body string) bool {
	return navigatorShadowRe.MatchString(body)
}

const aliasGlobal = `(?:` + globalChain + `\s*\.\s*)?`
const aliasSWMember = `(?:\s*(?:\?\.|\.)\s*serviceWorker|\s*(?:\?\.)?\s*\[\s*["']serviceWorker["']\s*\])`

var aliasDeclRe = regexp.MustCompile(
	`\b(?:const|let|var)\s+(?P<sw1>[A-Za-z_$][\w$]*)\s*=\s*` +
		aliasGlobal + `navigator` + aliasSWMember +
		`|\b(?:const|let|var)\s*\{\s*serviceWorker\s*:\s*(?P<sw2>[A-Za-z_$][\w$]*)\s*\}\s*=\s*` +
		aliasGlobal + `navigator\b` +
		`|\b(?:const|let|var)\s*\{\s*(?P<sw3>serviceWorker)\s*\}\s*=\s*` +
		aliasGlobal + `navigator\b` +
		`|(?:^|[;{}(),])\s*(?P<sw4>[A-Za-z_$][\w$]*)\s*=\s*` +
		aliasGlobal + `navigator` + aliasSWMember)

// navAliasDeclRe is const nav = navigator (or nav =
// navigator); a following member access means the alias
// binds that member, not navigator, and is rejected in
// rewriteAliases.
var navAliasDeclRe = regexp.MustCompile(
	`\b(?:const|let|var)\s+(?P<nav1>[A-Za-z_$][\w$]*)\s*=\s*` +
		aliasGlobal + `navigator\b` +
		`|(?:^|[;{}(),])\s*(?P<nav2>[A-Za-z_$][\w$]*)\s*=\s*` +
		aliasGlobal + `navigator\b`)

// rewriteAliases rewrites alias register calls
// (const sw = navigator.serviceWorker; sw.register(...),
// const nav = navigator; nav.serviceWorker.register(...))
// to the canonical receiver, respecting declaration order
// and reassignment: a use before the declaration, or
// after the alias is reassigned, is not rewritten. The
// canonical receiver is window-qualified so a shadowed
// local navigator does not suppress an alias taken from
// window.navigator; an alias taken from a shadowed bare
// navigator is not rewritten at all.
func rewriteAliases(body string) string {
	type alias struct {
		name string
		from int
		nav  bool
	}
	shadowed := navigatorShadowed(body)
	qualShadowed := review28bShadowedQualifiers(body)
	var aliases []alias
	collect := func(re *regexp.Regexp, nav bool) {
		names := re.SubexpNames()
		for _, d := range re.FindAllStringSubmatchIndex(body, -1) {
			decl := body[d[0]:d[1]]
			if shadowed && !strings.Contains(decl, ".navigator") {
				continue
			}
			if review28bAliasShadowed(decl, qualShadowed) {
				continue
			}
			if nav {
				rest := strings.TrimSpace(body[d[1]:])
				if strings.HasPrefix(rest, ".") ||
					strings.HasPrefix(rest, "[") ||
					strings.HasPrefix(rest, "?.") {
					continue
				}
			}
			for gi, gname := range names {
				if gname == "" || d[2*gi] < 0 {
					continue
				}
				name := body[d[2*gi]:d[2*gi+1]]
				if name != "" && name != "navigator" {
					aliases = append(aliases, alias{name, d[1], nav})
				}
			}
		}
	}
	collect(aliasDeclRe, false)
	collect(navAliasDeclRe, true)
	if len(aliases) == 0 {
		return body
	}
	// Bound alias work: each alias scans the body, so an
	// adversarial body full of declarations must not make
	// the rewrite quadratic. Real code has a handful.
	if len(aliases) > 64 {
		aliases = aliases[:64]
	}
	type edit struct{ start, end int }
	var edits []edit
	for _, a := range aliases {
		use := `\b` + regexp.QuoteMeta(a.name)
		if a.nav {
			use += memberOf("serviceWorker")
		}
		use += memberOf("register") + `\s*(?:\?\.)?\s*\(`
		useRe := regexcache.MustCompile(use)
		reassignRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(a.name) +
			`\s*(?:[+\-*/%&|^]?=|\+\+|--)`)
		for _, m := range useRe.FindAllStringIndex(body, -1) {
			if m[0] < a.from || precededByMember(body, m[0]) {
				continue
			}
			reassigned := false
			for _, loc := range reassignRe.FindAllStringIndex(body[a.from:m[0]], -1) {
				// ==, === and => are not reassignment.
				after := a.from + loc[1]
				if after < m[0] && (body[after] == '=' || body[after] == '>') {
					continue
				}
				reassigned = true
			}
			if reassigned {
				continue
			}
			edits = append(edits, edit{m[0], m[1]})
		}
	}
	if len(edits) == 0 {
		return body
	}
	// Sort edits descending by start, drop overlaps.
	for i := 0; i < len(edits); i++ {
		for j := i + 1; j < len(edits); j++ {
			if edits[j].start > edits[i].start {
				edits[i], edits[j] = edits[j], edits[i]
			}
		}
	}
	out := body
	lastStart := len(body) + 1
	for _, e := range edits {
		if e.end > lastStart {
			continue
		}
		out = out[:e.start] + "window.navigator.serviceWorker.register(" + out[e.end:]
		lastStart = e.start
	}
	return out
}
