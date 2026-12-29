package protocolhandlerguard

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Review 2026-12-29: a string the browser runs as code
// inventories like the direct form however it is reached.
// lexJSStringEvalD lexes the snippet, then lexes each such
// string argument (literal or +-concatenation of literals)
// and appends it, placeholder indices offset into the
// merged literal table. Reached forms: eval / Function /
// setTimeout / setInterval directly (global or
// window/globalThis/self qualified only -- a member
// foo.eval is not the global), parenthesised, indirect
// comma eval ((0,eval)(...)), .call/.apply on those
// globals, Reflect.apply over them, multi-argument
// Function (the last argument is the body; earlier ones
// are parameter names, not code), and a data: JavaScript
// URL handed to dynamic import (percent- or
// base64-encoded). Depth is capped; inert strings, a
// lookalike member, and non-JavaScript data: URLs stay
// inert.
const (
	concatD = "\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*"
	qualD   = `(?:(?:window|globalThis|self)\s*\.\s*)?`
	prefixD = `(?:^|[^A-Za-z0-9_$.])`
	parenD  = `(?:\(\s*){0,3}`
)

var (
	directCodeReD = regexp.MustCompile(prefixD + qualD +
		`(?:eval|setTimeout|setInterval)\s*\(\s*` + parenD +
		"(" + concatD + ")")
	functionCodeReD = regexp.MustCompile(prefixD + qualD +
		`Function\s*\(\s*(` + parenD + concatD +
		`(?:\s*\))?(?:\s*,\s*` + parenD + concatD +
		`(?:\s*\))?)*)`)
	commaCodeReD = regexp.MustCompile(prefixD +
		`\(\s*(?:[0-9]+|void\s+0|true|false|null|undefined)\s*,\s*` +
		qualD + `(?:eval|Function|setTimeout|setInterval)\s*\)\s*\(\s*` +
		parenD + "(" + concatD + ")")
	callCodeReD = regexp.MustCompile(prefixD + qualD +
		`(?:eval|Function|setTimeout|setInterval)\s*\.\s*call\s*\(\s*[^,()]*,\s*` +
		parenD + "(" + concatD + ")")
	applyCodeReD = regexp.MustCompile(prefixD + qualD +
		`(?:eval|Function|setTimeout|setInterval)\s*\.\s*apply\s*\(\s*[^,()]*,\s*\[\s*` +
		parenD + "(" + concatD + ")")
	reflectCodeReD = regexp.MustCompile(prefixD + qualD +
		`Reflect\s*\.\s*apply\s*\(\s*` + qualD +
		`(?:eval|Function|setTimeout|setInterval)\s*,\s*[^,()]*,\s*\[\s*` +
		parenD + "(" + concatD + ")")
	importCodeReD = regexp.MustCompile(prefixD +
		`import\s*\(\s*` + parenD + "(" + concatD + ")")
	placeholderReD = regexp.MustCompile("\x01([0-9]+)\x02")
)

func lexJSStringEvalD(snippet string) (string, []string) {
	return lexJSStringEvalDepthD(snippet, 0)
}

func lexJSStringEvalDepthD(snippet string, depth int) (string, []string) {
	code, literals := lexJS(snippet)
	if depth >= 3 {
		return code, literals
	}
	var inners []string
	collect := func(re *regexp.Regexp, lastArg, dataURL bool) {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			arg := m[1]
			if lastArg {
				// Function(a, b, body): only the
				// last literal argument is code.
				if i := strings.LastIndex(arg, ","); i >= 0 {
					arg = arg[i+1:]
				}
			}
			inner, ok := joinPlaceholdersD(arg, literals)
			if !ok || inner == "" {
				continue
			}
			if dataURL {
				decoded, ok := decodeDataJSD(inner)
				if !ok || decoded == "" {
					continue
				}
				inner = decoded
			}
			inners = append(inners, inner)
		}
	}
	collect(directCodeReD, false, false)
	collect(functionCodeReD, true, false)
	collect(commaCodeReD, false, false)
	collect(callCodeReD, false, false)
	collect(applyCodeReD, false, false)
	collect(reflectCodeReD, false, false)
	collect(importCodeReD, false, true)
	for _, inner := range inners {
		innerCode, innerLits := lexJSStringEvalDepthD(inner, depth+1)
		offset := len(literals)
		innerCode = placeholderReD.ReplaceAllStringFunc(innerCode,
			func(s string) string {
				n, _ := strconv.Atoi(
					placeholderReD.FindStringSubmatch(s)[1])
				return "\x01" + strconv.Itoa(n+offset) + "\x02"
			})
		literals = append(literals, innerLits...)
		code += ";\n" + innerCode
	}
	return code, literals
}

// joinPlaceholdersD concatenates the literal values an
// argument's placeholders name, in order.
func joinPlaceholdersD(arg string, literals []string) (string, bool) {
	var b strings.Builder
	for _, p := range placeholderReD.FindAllStringSubmatch(arg, -1) {
		n, err := strconv.Atoi(p[1])
		if err != nil || n < 0 || n >= len(literals) {
			return "", false
		}
		b.WriteString(literals[n])
	}
	return b.String(), true
}

// decodeDataJSD returns the code of a data: JavaScript
// URL (text/javascript or application/javascript,
// percent- or base64-encoded); anything else is not code
// this page runs from the literal.
func decodeDataJSD(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < len("data:") || !strings.EqualFold(s[:len("data:")], "data:") {
		return "", false
	}
	rest := s[len("data:"):]
	i := strings.Index(rest, ",")
	if i < 0 {
		return "", false
	}
	meta, payload := strings.ToLower(rest[:i]), rest[i+1:]
	parts := strings.Split(meta, ";")
	if parts[0] != "text/javascript" && parts[0] != "application/javascript" {
		return "", false
	}
	for _, p := range parts[1:] {
		if strings.TrimSpace(p) == "base64" {
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.RawStdEncoding,
				base64.URLEncoding, base64.RawURLEncoding,
			} {
				if raw, err := enc.DecodeString(
					strings.TrimSpace(payload)); err == nil {
					return string(raw), true
				}
			}
			return "", false
		}
	}
	decoded, err := url.PathUnescape(payload)
	if err != nil {
		return "", false
	}
	return decoded, true
}
