package cachestorageguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Third pass 2026-12-29: Reflect.get alias/bind forms
// fold to the plain Reflect.get spelling before the
// second-pass fold to obj.prop: window.Reflect (and
// globalThis/self), an alias of Reflect
// (const R = Reflect; R.get(...)), an alias of
// Reflect.get (assignment, {get: g} destructuring, or
// .bind(...)), chains of those, and the inline bound
// call Reflect.get.bind(null)(...). A member lookalike
// (foo.Reflect, foo.g), a shadowed Reflect, or an alias
// reassigned to something else is not folded.

var (
	h29cReflectShadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Reflect\b|\bimport\s+(?:\{[^}]*\bReflect\b|Reflect\b)|\([^)]*\bReflect\b[^)]*\)\s*=>|\bReflect\s*=>|(?:^|[;{}])\s*(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\s*=(?:[^=>]|$)`)
	h29cQualifiedRe = regexp.MustCompile(
		`\b(window|globalThis|self)\s*\.\s*Reflect\b`)
	h29cObjAliasRe = regexp.MustCompile(
		`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:;|,|\)|\]|}|$)`)
	h29cFuncAliasRe = regexp.MustCompile(
		`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*get\b(?:\s*\.\s*bind\s*\([^()]*\))?\s*(?:;|,|\)|\]|}|$)`)
	h29cDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bget(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?[^{}]*\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	h29cBoundInlineRe = regexp.MustCompile(
		`\bReflect\s*\.\s*get\s*\.\s*bind\s*\([^()]*\)\s*\(`)
)

func h29cNormalizeReflectAliases(code string) string {
	if !strings.Contains(code, "Reflect") {
		return code
	}
	if h29cReflectShadowRe.MatchString(code) {
		return code
	}
	// window.Reflect / globalThis.Reflect / self.Reflect
	// is the global Reflect, unless that qualifier name
	// is itself locally declared.
	code = h29cRewrite(code, h29cQualifiedRe, func(sub []string) (string, bool) {
		decl := regexcache.MustCompile(`\b(?:const|let|var|function|class)\s+` + sub[1] + `\b`)
		if decl.MatchString(code) {
			return "", false
		}
		return "Reflect", true
	})
	objAliases := map[string]bool{"Reflect": true}
	funcAliases := map[string]bool{}
	for iter := 0; iter < 8; iter++ {
		changed := false
		collect := func(name string, into map[string]bool) {
			if name != "" && name != "Reflect" && !into[name] {
				into[name] = true
				changed = true
			}
		}
		for _, m := range h29cObjAliasRe.FindAllStringSubmatchIndex(code, -1) {
			name, rhs := code[m[2]:m[3]], code[m[4]:m[5]]
			if objAliases[rhs] && !h29cReassigned(code, name, objAliases, funcAliases) {
				collect(name, objAliases)
			}
		}
		for _, m := range h29cFuncAliasRe.FindAllStringSubmatchIndex(code, -1) {
			name, rhs := code[m[2]:m[3]], code[m[4]:m[5]]
			if objAliases[rhs] && !h29cReassigned(code, name, objAliases, funcAliases) {
				collect(name, funcAliases)
			}
		}
		for _, m := range h29cDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			name := "get"
			if m[2] >= 0 {
				name = code[m[2]:m[3]]
			}
			rhs := code[m[4]:m[5]]
			if objAliases[rhs] && !h29cReassigned(code, name, objAliases, funcAliases) {
				collect(name, funcAliases)
			}
		}
		// Rewrite usages to the canonical spelling.
		for name := range objAliases {
			if name == "Reflect" {
				continue
			}
			q := regexp.QuoteMeta(name)
			bound := regexcache.MustCompile(`\b` + q + `\s*\.\s*get\s*\.\s*bind\s*\([^()]*\)\s*\(`)
			if next := h29cRewrite(code, bound, func([]string) (string, bool) {
				return "Reflect.get(", true
			}); next != code {
				code, changed = next, true
			}
			plain := regexcache.MustCompile(`\b` + q + `\s*\.\s*get\s*\(`)
			if next := h29cRewrite(code, plain, func([]string) (string, bool) {
				return "Reflect.get(", true
			}); next != code {
				code, changed = next, true
			}
		}
		for name := range funcAliases {
			q := regexp.QuoteMeta(name)
			bound := regexcache.MustCompile(`\b` + q + `\s*\.\s*bind\s*\([^()]*\)\s*\(`)
			if next := h29cRewrite(code, bound, func([]string) (string, bool) {
				return "Reflect.get(", true
			}); next != code {
				code, changed = next, true
			}
			call := regexcache.MustCompile(`\b` + q + `\s*\(`)
			if next := h29cRewrite(code, call, func([]string) (string, bool) {
				return "Reflect.get(", true
			}); next != code {
				code, changed = next, true
			}
		}
		if next := h29cRewrite(code, h29cBoundInlineRe, func([]string) (string, bool) {
			return "Reflect.get(", true
		}); next != code {
			code, changed = next, true
		}
		if !changed {
			break
		}
	}
	return code
}

// h29cReassigned reports whether name is assigned any
// value that is not itself a Reflect/Reflect.get alias
// form; such an alias cannot be trusted at any use.
func h29cReassigned(code, name string, objAliases, funcAliases map[string]bool) bool {
	q := regexp.QuoteMeta(name)
	if regexcache.MustCompile(`\b` + q + `\s*(?:\+=|-=|\*=|/=|\+\+|--)`).MatchString(code) {
		return true
	}
	assign := regexcache.MustCompile(`\b` + q + `\s*(==|=>|=)\s*([A-Za-z_$][A-Za-z0-9_$]*)?(\s*\.\s*get\b)?`)
	for _, m := range assign.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && code[m[0]-1] == '.' {
			continue // member assignment binds no local
		}
		if code[m[2]:m[3]] != "=" {
			continue // comparison or arrow, not assignment
		}
		rhs := ""
		if m[4] >= 0 {
			rhs = code[m[4]:m[5]]
		}
		if objAliases[rhs] {
			continue // = Reflect-alias or = Reflect-alias.get
		}
		// A declaration with no simple RHS (destructuring
		// is handled by the caller) or any other value
		// breaks the alias.
		_ = funcAliases
		return true
	}
	return false
}

// h29cRewrite applies re only at a boundary (not glued
// to a preceding identifier, dot or index), so member
// lookalikes stay inert.
func h29cRewrite(code string, re *regexp.Regexp,
	repl func(sub []string) (string, bool)) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == ']' || prev == '_' ||
				prev == '$' || prev >= '0' && prev <= '9' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' || prev >= 0x80 {
				continue
			}
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = code[m[2*i]:m[2*i+1]]
			}
		}
		text, ok := repl(sub)
		if !ok {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(text)
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}
