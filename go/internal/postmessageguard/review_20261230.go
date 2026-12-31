package postmessageguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strconv"
	"strings"
)

// Review 2026-12-30 (Lane O wave2): indirect invocation
// spellings execute identically to the direct send /
// listener shapes but were missed -- .call/.apply on
// postMessage/addEventListener, Reflect.apply,
// Reflect.get(...).call/.apply, a const bound alias and
// a destructured alias. They are folded to the direct
// form on the lexed code (literals are placeholders, so
// payload text cannot pose as syntax). A declared
// Reflect shadows the global, a reassigned alias is left
// alone, and a foreign foo.addEventListener stays inert
// (any receiver may hold a window for postMessage, as
// with the direct shape, but a listener counts only on
// the window).

const ident30 = `[A-Za-z_$][A-Za-z0-9_$]*`
const dotted30 = ident30 + `(?:\s*\.\s*` + ident30 + `)*`

var (
	reflectGetCallRe30 = regexp.MustCompile(
		`Reflect\s*\.\s*get\s*\(\s*[^,()]+,\s*\x01([0-9]+)\x02\s*\)` +
			`\s*\.\s*call\s*\(\s*[^,()]+,`)
	reflectGetApplyRe30 = regexp.MustCompile(
		`Reflect\s*\.\s*get\s*\(\s*[^,()]+,\s*\x01([0-9]+)\x02\s*\)` +
			`\s*\.\s*apply\s*\(\s*[^,()]+,\s*\[([^\]]*)\]\s*\)`)
	reflectApplyRe30 = regexp.MustCompile(
		`(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\s*\.\s*apply\s*\(\s*(` +
			dotted30 + `)\s*,\s*[^,()]+,\s*\[([^\]]*)\]\s*\)`)
	methodCallRe30 = regexp.MustCompile(
		`(` + dotted30 + `\s*\.\s*)?(postMessage|addEventListener)` +
			`\s*\.\s*call\s*\(\s*[^,()]+,`)
	methodApplyRe30 = regexp.MustCompile(
		`(` + dotted30 + `\s*\.\s*)?(postMessage|addEventListener)` +
			`\s*\.\s*apply\s*\(\s*[^,()]+,\s*\[([^\]]*)\]\s*\)`)
	boundSendRe30 = regexp.MustCompile(
		`\bconst\s+(` + ident30 + `)\s*=\s*(?:` + dotted30 +
			`\s*\.\s*)?postMessage\s*\.\s*bind\s*\([^()]*\)`)
	boundListenerRe30 = regexp.MustCompile(
		`\bconst\s+(` + ident30 + `)\s*=\s*(?:(?:window|self|globalThis)` +
			`\s*\.\s*)?addEventListener\s*\.\s*bind\s*\([^()]*\)`)
	destructureSendRe30 = regexp.MustCompile(
		`\bconst\s*\{\s*postMessage\s*:\s*(` + ident30 + `)\s*\}\s*=\s*` + dotted30)
	destructureListenerRe30 = regexp.MustCompile(
		`\bconst\s*\{\s*addEventListener\s*:\s*(` + ident30 +
			`)\s*\}\s*=\s*(?:window|self|globalThis)\b`)
	declaredReflectRe30 = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Reflect\b`)
)

// directName30 is the direct spelling an indirect
// invocation of name folds to, or "" when the receiver
// spelling does not prove a window listener.
func directName30(receiver, name string) string {
	if name == "postMessage" {
		return "postMessage("
	}
	switch strings.ReplaceAll(strings.TrimSpace(receiver), " ", "") {
	case "", "window.", "self.", "globalThis.":
		return "window.addEventListener("
	}
	return ""
}

func normalizeIndirect20261230(code string, literals []string) string {
	if !strings.Contains(code, "call") && !strings.Contains(code, "apply") &&
		!strings.Contains(code, "bind") && !strings.Contains(code, "postMessage") &&
		!strings.Contains(code, "addEventListener") {
		return code
	}
	shadowed := declaredReflectRe30.MatchString(code)
	if !shadowed {
		literalName := func(idx string) string {
			n, err := strconv.Atoi(idx)
			if err != nil || n < 0 || n >= len(literals) {
				return ""
			}
			if literals[n] == "postMessage" || literals[n] == "addEventListener" {
				return literals[n]
			}
			return ""
		}
		code = reflectGetCallRe30.ReplaceAllStringFunc(code, func(m string) string {
			sub := reflectGetCallRe30.FindStringSubmatch(m)
			if name := literalName(sub[1]); name != "" {
				return directName30("", name)
			}
			return m
		})
		code = reflectGetApplyRe30.ReplaceAllStringFunc(code, func(m string) string {
			sub := reflectGetApplyRe30.FindStringSubmatch(m)
			if name := literalName(sub[1]); name != "" {
				return directName30("", name) + sub[2] + ")"
			}
			return m
		})
		code = reflectApplyRe30.ReplaceAllStringFunc(code, func(m string) string {
			sub := reflectApplyRe30.FindStringSubmatch(m)
			fn := strings.ReplaceAll(sub[1], " ", "")
			for _, name := range []string{"postMessage", "addEventListener"} {
				if fn == name || strings.HasSuffix(fn, "."+name) {
					receiver := strings.TrimSuffix(fn, name)
					if direct := directName30(receiver, name); direct != "" {
						return direct + sub[2] + ")"
					}
				}
			}
			return m
		})
	}
	code = methodCallRe30.ReplaceAllStringFunc(code, func(m string) string {
		sub := methodCallRe30.FindStringSubmatch(m)
		if direct := directName30(sub[1], sub[2]); direct != "" {
			return direct
		}
		return m
	})
	code = methodApplyRe30.ReplaceAllStringFunc(code, func(m string) string {
		sub := methodApplyRe30.FindStringSubmatch(m)
		if direct := directName30(sub[1], sub[2]); direct != "" {
			return direct + sub[3] + ")"
		}
		return m
	})
	// Const bound / destructured aliases: fold call sites
	// after the declaration. A reassignment leaves the
	// alias alone rather than guessing which calls send.
	aliases := []struct {
		re     *regexp.Regexp
		direct string
	}{
		{boundSendRe30, "postMessage("},
		{destructureSendRe30, "postMessage("},
		{boundListenerRe30, "window.addEventListener("},
		{destructureListenerRe30, "window.addEventListener("},
	}
	for _, alias := range aliases {
		for _, m := range alias.re.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if name == "postMessage" || name == "addEventListener" {
				continue
			}
			rest := code[m[1]:]
			if regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*=(?:[^=>]|$)`).MatchString(rest) {
				continue
			}
			quoted := regexp.QuoteMeta(name)
			rest = regexcache.MustCompile(`\b`+quoted+`\s*\.\s*call\s*\(\s*[^,()]+,`).
				ReplaceAllString(rest, alias.direct)
			rest = regexcache.MustCompile(`\b`+quoted+`\s*\.\s*apply\s*\(\s*[^,()]+,\s*\[([^\]]*)\]\s*\)`).
				ReplaceAllString(rest, alias.direct+"$1)")
			rest = regexcache.MustCompile(`\b`+quoted+`\s*\(`).
				ReplaceAllString(rest, alias.direct)
			code = code[:m[1]] + rest
		}
	}
	return code
}
