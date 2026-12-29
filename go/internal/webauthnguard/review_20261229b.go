package webauthnguard

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Review 2026-12-29b helpers (encoding / duplicate
// fields): computed member names spelled through
// atob / String.fromCharCode / decodeURIComponent
// resolve to the same member credentialguard already
// folds, and a destructure binding in any entry
// position — quoted, computed or duplicate — binds
// the same object as the first-entry spelling the
// destructure patterns reach. Only category shapes
// are ever emitted; decoded names are scan-time only.

var (
	bracketExprReB = regexp.MustCompile(`\[([^\[\]]{1,300})\]`)
	placeholderBRe = regexp.MustCompile(
		"^(?:\x01[0-9]+\x02\\s*(?:\\+\\s*)?)+$")
	charCodeBRe = regexp.MustCompile(
		`^String\.from(?:CharCode|CodePoint)\(\s*([0-9][0-9,\s]*)\)$`)
	atobBRe = regexp.MustCompile(
		`^(?:(?:window|globalThis|self)\s*\.\s*)?atob\(\s*(.+)\)$`)
	decodeURIBRe = regexp.MustCompile(
		`^(?:decodeURIComponent|decodeURI|unescape)\(\s*(.+)\)$`)
)

// normalizeComputedMembersB folds a bracket member
// whose expression statically resolves to an
// identifier to dot form.
func normalizeComputedMembersB(code string, literals []string) string {
	if !strings.Contains(code, "[") {
		return code
	}
	for round := 0; round < 3; round++ {
		changed := false
		code = bracketExprReB.ReplaceAllStringFunc(code, func(m string) string {
			sub := bracketExprReB.FindStringSubmatch(m)
			name, ok := evalComputedExprB(strings.TrimSpace(sub[1]), literals)
			if !ok || !identRe.MatchString(name) {
				return m
			}
			changed = true
			return "." + name
		})
		if !changed {
			break
		}
	}
	return code
}

func evalComputedExprB(expr string, literals []string) (string, bool) {
	expr = strings.TrimSpace(expr)
	if placeholderBRe.MatchString(expr) {
		return literalName(literals, expr), true
	}
	if m := charCodeBRe.FindStringSubmatch(expr); m != nil {
		var b strings.Builder
		for _, part := range strings.Split(m[1], ",") {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || n < 0 || n > 0x10FFFF {
				return "", false
			}
			b.WriteRune(rune(n))
		}
		return b.String(), true
	}
	if m := atobBRe.FindStringSubmatch(expr); m != nil {
		inner, ok := evalComputedExprB(m[1], literals)
		if !ok {
			return "", false
		}
		decoded, err := base64.StdEncoding.DecodeString(
			strings.TrimSpace(inner))
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(
				strings.TrimSpace(inner))
		}
		return string(decoded), err == nil
	}
	if m := decodeURIBRe.FindStringSubmatch(expr); m != nil {
		inner, ok := evalComputedExprB(m[1], literals)
		if !ok {
			return "", false
		}
		decoded, err := url.PathUnescape(inner)
		return decoded, err == nil
	}
	return "", false
}

// normalizeDestructuresB rewrites a destructure whose
// tracked bindings (credentials / navigator /
// PublicKeyCredential / create) sit in any entry
// position, quoted, computed or duplicated, into
// canonical single-entry destructures the existing
// patterns judge, in source order at the same spot.
// Other entries become plain assignments so a rebound
// tracked alias is still invalidated. A destructure
// with no tracked binding is left untouched.
func normalizeDestructuresB(code string, literals []string) string {
	var out strings.Builder
	for i := 0; i < len(code); {
		if code[i] != '{' {
			out.WriteByte(code[i])
			i++
			continue
		}
		end := matchingBraceB(code, i)
		if end < 0 {
			out.WriteString(code[i:])
			break
		}
		rest := code[end+1:]
		trimmed := strings.TrimLeft(rest, " \t\r\n")
		if !strings.HasPrefix(trimmed, "=") ||
			strings.HasPrefix(trimmed, "==") ||
			strings.HasPrefix(trimmed, "=>") {
			out.WriteString(code[i : end+1])
			i = end + 1
			continue
		}
		rhsText := strings.TrimLeft(trimmed[1:], " \t\r\n")
		rhs, rhsLen := simpleChainB(rhsText)
		if rhs == "" {
			out.WriteString(code[i : end+1])
			i = end + 1
			continue
		}
		stmts, tracked := destructureStmtsB(
			code[i+1:end], rhs, literals)
		if !tracked {
			out.WriteString(code[i : end+1])
			i = end + 1
			continue
		}
		out.WriteString(strings.Join(stmts, ";"))
		out.WriteString(";")
		// Consume the = RHS as well; the canonical
		// statements already carry it.
		i = len(code) - len(rhsText) + rhsLen
	}
	return out.String()
}

var trackedKeysB = map[string]bool{
	"credentials": true, "navigator": true,
	"PublicKeyCredential": true, "create": true,
}

// destructureStmtsB renders one destructure pattern's
// entries as canonical statements against rhs.
func destructureStmtsB(pattern, rhs string, literals []string) ([]string, bool) {
	var stmts []string
	tracked := false
	for _, entry := range splitTopLevelB(pattern) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "...") {
			if alias := strings.TrimSpace(entry[3:]); identRe.MatchString(alias) {
				stmts = append(stmts, alias+"=0")
			}
			continue
		}
		key, alias, found := cutTopLevelB(entry, ':')
		key = entryKeyB(key, literals)
		if !found {
			alias = key
		}
		alias = strings.TrimSpace(alias)
		// A default value does not change the binding.
		if plain, _, hasDefault := cutTopLevelB(alias, '='); hasDefault {
			alias = strings.TrimSpace(plain)
		}
		if strings.HasPrefix(alias, "{") && strings.HasSuffix(alias, "}") {
			// Nested pattern: {navigator:{credentials:c}}
			// binds against rhs.navigator.
			inner, innerTracked := destructureStmtsB(
				alias[1:len(alias)-1], rhs+"."+key, literals)
			stmts = append(stmts, inner...)
			tracked = tracked || innerTracked
			continue
		}
		if !identRe.MatchString(alias) {
			continue
		}
		if trackedKeysB[key] {
			stmts = append(stmts,
				"{"+key+":"+alias+"}="+rhs)
			tracked = true
		} else {
			stmts = append(stmts, alias+"=0")
		}
	}
	return stmts, tracked
}

// entryKeyB resolves a destructure entry key spelling:
// identifier, computed .name (already folded by the
// lexer), quoted placeholder, or placeholder concat.
func entryKeyB(key string, literals []string) string {
	key = strings.TrimSpace(key)
	key = strings.TrimPrefix(key, ".")
	if placeholderBRe.MatchString(key) {
		return literalName(literals, key)
	}
	return key
}

// simpleChainB reads a plain member chain (navigator,
// window.navigator, nav) at the start of s.
func simpleChainB(s string) (string, int) {
	i := 0
	for i < len(s) && (isIdentByte(s[i]) || s[i] == '.' ||
		s[i] == ' ' || s[i] == '\t') {
		i++
	}
	chain := strings.ReplaceAll(strings.TrimSpace(s[:i]), " ", "")
	chain = strings.ReplaceAll(chain, "\t", "")
	if chain == "" || strings.HasPrefix(chain, ".") ||
		strings.HasSuffix(chain, ".") ||
		strings.Contains(chain, "..") {
		return "", 0
	}
	for _, part := range strings.Split(chain, ".") {
		if !identRe.MatchString(part) {
			return "", 0
		}
	}
	return chain, i
}

func matchingBraceB(code string, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitTopLevelB splits on commas outside any bracket.
func splitTopLevelB(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// cutTopLevelB cuts at the first sep outside brackets.
func cutTopLevelB(s string, sep byte) (string, string, bool) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
		default:
			if s[i] == sep && depth == 0 {
				// A default's = inside a nested pattern
				// is handled by the depth check; a ==
				// comparison is not a separator.
				if sep == '=' && i+1 < len(s) && s[i+1] == '=' {
					continue
				}
				return s[:i], s[i+1:], true
			}
		}
	}
	return s, "", false
}
