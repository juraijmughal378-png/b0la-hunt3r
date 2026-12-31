package locationguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// 2026-12-29 third-pass normalisation, run before the
// second pass: spellings a browser executes identically
// to the direct shapes are folded to forms the second
// pass already handles -- window/globalThis/self indexed
// frames (window.frames[0]) to window, Reflect.get
// reached through call/apply/bind (Reflect.get ignores
// its receiver) to Reflect.get, destructuring from a
// dotted base (const {navigator: nav} = window, nested,
// computed-key and Reflect.get itself included) to plain
// alias declarations, multi-declarator declarations
// (const a = navigator, b = a) split into single ones, a
// statement assignment alias (let a; a = navigator) to a
// declaration (first assignment only, so a later
// reassignment still invalidates uses after it), a
// double-parenthesised alias to a single one, and a
// literal-alias-plus-literal concatenation key
// (navigator[k+'board']) to a literal concatenation. A
// declared Reflect/window/globalThis/self shadows the
// global and is left alone, as are foreign members.

const (
	ident29c     = `[A-Za-z_$][A-Za-z0-9_$]*`
	dotted29c    = ident29c + `(?:\s*\.\s*` + ident29c + `)*`
	lit29c       = quoted29b
	litConcat29c = lit29c + `(?:\s*\+\s*` + lit29c + `)*`
	decl29c      = ident29c + `(?:\s*=\s*(?:\(?\s*` + dotted29c +
		`\s*\)?|` + litConcat29c + `|[0-9]+(?:\.[0-9]+)?))?`
)

var (
	frameIndexRe29c = regexp.MustCompile(
		`(?:window|globalThis|self)\s*\.\s*frames\s*\[\s*[0-9]+\s*\]`)
	doubleParenRe29c = regexp.MustCompile(
		`\(\(\s*(` + dotted29c + `)\s*\)\)`)
	parenDeclRe29c = regexp.MustCompile(
		`\b(const|let|var)\s+(` + ident29c +
			`)\s*=\s*\(\s*(` + dotted29c + `)\s*\)`)
	multiDeclRe29c = regexp.MustCompile(
		`\b(const|let|var)\s+(` + decl29c +
			`(?:\s*,\s*` + decl29c + `)+)\s*([;)\]}]|$)`)
	assignRe29c = regexp.MustCompile(
		`(` + ident29c + `)\s*=\s*(\(?\s*` + dotted29c +
			`\s*\)?|` + litConcat29c + `)`)
	destructureRe29c = regexp.MustCompile(
		`\b(const|let|var)\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*(` +
			dotted29c + `)`)
	concatRe29c = regexp.MustCompile(
		`(?:` + lit29c + `|` + ident29c + `)(?:\s*\+\s*(?:` +
			lit29c + `|` + ident29c + `))+`)
	concatPartRe29c    = regexp.MustCompile(lit29c + `|` + ident29c)
	bracketConcatRe29c = regexp.MustCompile(
		`\[\s*(` + litConcat29c + `)\s*\]`)
)

type edit29c struct {
	start, end int
	text       string
}

func applyEdits29c(code string, edits []edit29c) string {
	if len(edits) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, e := range edits {
		if e.start < last {
			continue
		}
		out.WriteString(code[last:e.start])
		out.WriteString(e.text)
		last = e.end
	}
	out.WriteString(code[last:])
	return out.String()
}

func stripSpace29c(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
}

func prevNonSpace29c(code string, i int) byte {
	for i > 0 {
		i--
		if code[i] != ' ' && code[i] != '\t' &&
			code[i] != '\n' && code[i] != '\r' {
			return code[i]
		}
	}
	return 0
}

func nextNonSpace29c(code string, i int) byte {
	for i < len(code) {
		if code[i] != ' ' && code[i] != '\t' &&
			code[i] != '\n' && code[i] != '\r' {
			return code[i]
		}
		i++
	}
	return 0
}

// reflectForms29c folds Reflect.get.call/apply/bind and
// a global-qualified Reflect.get to plain Reflect.get.
// prefix is "" or a global name that is not shadowed.
func reflectForms29c(code, prefix string) string {
	p := ""
	if prefix != "" {
		p = prefix + `\s*\.\s*`
	}
	code = rewrite29b(code, regexcache.MustCompile(
		p+`Reflect\s*\.\s*get\s*\.\s*call\s*\(\s*[^,()]*\s*,\s*`),
		func(sub []string) string { return "Reflect.get(" })
	code = rewrite29b(code, regexcache.MustCompile(
		p+`Reflect\s*\.\s*get\s*\.\s*apply\s*\(\s*[^,()]*\s*,\s*\[([^\]]*)\]\s*\)`),
		func(sub []string) string {
			return "Reflect.get(" + sub[1] + ")"
		})
	code = rewrite29b(code, regexcache.MustCompile(
		p+`Reflect\s*\.\s*get\s*\.\s*bind\s*\(\s*(?:null|undefined|window|globalThis|self|this)?\s*\)`),
		func(sub []string) string { return "Reflect.get" })
	if prefix != "" {
		code = rewrite29b(code, regexcache.MustCompile(
			p+`Reflect\s*\.\s*get\b`),
			func(sub []string) string { return "Reflect.get" })
	}
	return code
}

func splitTopLevel29c(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[':
			depth++
		case '}', ']':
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

func topLevelColon29c(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case ':':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// destructure29c turns const {prop: name} = base into
// const name = base.prop, recursively for nested
// patterns. Computed keys resolve through a literal or
// a literal string alias. Any entry it cannot prove
// (rest, defaults, array patterns) leaves the whole
// declaration untouched.
func destructure29c(code string) string {
	aliases := collectAliases29b(code)
	var edits []edit29c
	for _, m := range destructureRe29c.FindAllStringSubmatchIndex(code, -1) {
		if p := prevNonSpace29c(code, m[0]); p == '.' || p == '$' ||
			p == '_' || p >= '0' && p <= '9' ||
			p >= 'a' && p <= 'z' || p >= 'A' && p <= 'Z' {
			continue
		}
		if n := nextNonSpace29c(code, m[1]); n != 0 && n != ';' &&
			n != ',' && n != ')' && n != '}' && n != ']' {
			continue
		}
		keyword := code[m[2]:m[3]]
		pattern := code[m[4]:m[5]]
		base := stripSpace29c(code[m[6]:m[7]])
		// const {get: g} = window.Reflect binds the real
		// Reflect.get when window is not shadowed.
		for _, g := range []string{"window", "globalThis", "self"} {
			if base == g+".Reflect" && !declared29b(code, g) {
				base = "Reflect"
			}
		}
		var decls []string
		ok := true
		var walk func(entries []string, base string) bool
		walk = func(entries []string, base string) bool {
			for _, entry := range entries {
				entry = strings.TrimSpace(entry)
				if entry == "" || strings.HasPrefix(entry, "...") {
					return false
				}
				key, target := entry, entry
				if i := topLevelColon29c(entry); i >= 0 {
					key = strings.TrimSpace(entry[:i])
					target = strings.TrimSpace(entry[i+1:])
				}
				prop := ""
				switch {
				case identRe29b.MatchString(key):
					prop = key
				case strings.HasPrefix(key, "[") &&
					strings.HasSuffix(key, "]"):
					inner := strings.TrimSpace(key[1 : len(key)-1])
					if v, good := quotedConcatValue29b(inner); good {
						prop = v
					} else if def, isAlias := aliases[inner]; isAlias &&
						def.isStr &&
						useValid29b(code, inner, def.defEnd, m[0]) {
						prop = def.path
					} else {
						return false
					}
				default:
					if v, good := quotedConcatValue29b(key); good {
						prop = v
					} else {
						return false
					}
				}
				if !identRe29b.MatchString(prop) {
					return false
				}
				switch {
				case identRe29b.MatchString(target):
					decls = append(decls, keyword+" "+target+
						"="+base+"."+prop)
				case strings.HasPrefix(target, "{") &&
					strings.HasSuffix(target, "}"):
					if !walk(splitTopLevel29c(
						target[1:len(target)-1]), base+"."+prop) {
						return false
					}
				default:
					return false
				}
			}
			return true
		}
		ok = walk(splitTopLevel29c(pattern), base)
		if !ok || len(decls) == 0 {
			continue
		}
		edits = append(edits, edit29c{m[0], m[1],
			strings.Join(decls, ";")})
	}
	return applyEdits29c(code, edits)
}

// assign29c turns a statement assignment alias
// (let a; a = navigator;) into a declaration so the
// second pass can resolve it. Only the first qualifying
// assignment of a name is rewritten: a later
// reassignment stays in the text and invalidates uses
// after it, exactly as for a declared alias.
func assign29c(code string) string {
	seen := map[string]bool{}
	var edits []edit29c
	for _, m := range assignRe29c.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if canonicalNames29b[name] || seen[name] {
			continue
		}
		if p := prevNonSpace29c(code, m[0]); p != 0 && p != ';' &&
			p != '{' && p != '}' && p != '>' {
			continue
		}
		// A '>' boundary is a tag close, not an arrow:
		// () => A = navigator is an expression, not a
		// statement alias.
		if p := prevNonSpace29c(code, m[0]); p == '>' {
			i := m[0]
			for i > 0 && code[i-1] != '>' {
				i--
			}
			if i >= 2 && code[i-2] == '=' {
				continue
			}
		}
		if n := nextNonSpace29c(code, m[1]); n != 0 && n != ';' &&
			n != '}' {
			continue
		}
		seen[name] = true
		edits = append(edits, edit29c{m[0], m[1],
			"const " + name + "=" +
				strings.TrimSpace(code[m[4]:m[5]])})
	}
	return applyEdits29c(code, edits)
}

func paramShadowed29c(code, name string) bool {
	return regexcache.MustCompile(
		`function\s*(?:` + ident29c + `\s*)?\([^)]*\b` + name + `\b[^)]*\)` +
			`|\(\s*[^)]*\b` + name + `\b[^)]*\)\s*=>` +
			`|\b` + name + `\s*=>`).MatchString(code)
}

// concat29c replaces a literal string alias inside a
// concatenation (navigator[k+'board'], Reflect.get(o,
// k+'board'), const s = k+'board') with its literal, so
// the result is a plain literal concatenation. The
// alias must be in scope at the use: defined before it,
// not reassigned since, and not a parameter name.
func concat29c(code string) string {
	aliases := collectAliases29b(code)
	var edits []edit29c
	for _, m := range concatRe29c.FindAllStringIndex(code, -1) {
		segment := code[m[0]:m[1]]
		for _, p := range concatPartRe29c.FindAllStringIndex(segment, -1) {
			part := segment[p[0]:p[1]]
			def, isAlias := aliases[part]
			if !isAlias || !def.isStr {
				continue
			}
			start := m[0] + p[0]
			if start == def.namePos ||
				!useValid29b(code, part, def.defEnd, start) ||
				paramShadowed29c(code, part) {
				continue
			}
			if start > 0 && code[start-1] == '.' {
				continue
			}
			edits = append(edits, edit29c{start, m[0] + p[1],
				"'" + def.path + "'"})
		}
	}
	return applyEdits29c(code, edits)
}

// bracketFold29c folds a computed member through a
// literal concatenation (location['ass'+'ign']) to dot
// form when the bracket is in member position.
func bracketFold29c(code string) string {
	var edits []edit29c
	for _, m := range bracketConcatRe29c.FindAllStringSubmatchIndex(code, -1) {
		if p := prevNonSpace29c(code, m[0]); !(p == ']' || p == ')' ||
			p == '$' || p == '_' || p >= '0' && p <= '9' ||
			p >= 'a' && p <= 'z' || p >= 'A' && p <= 'Z') {
			continue
		}
		name, ok := quotedConcatValue29b(code[m[2]:m[3]])
		if !ok {
			continue
		}
		edits = append(edits, edit29c{m[0], m[1], "." + name})
	}
	return applyEdits29c(code, edits)
}

func normalize20261229c(code string) string {
	for pass := 0; pass < 4; pass++ {
		before := code
		code = rewrite29b(code, frameIndexRe29c,
			func(sub []string) string { return "window" })
		// window.window / globalThis.self and friends are
		// the same global object.
		for _, outer := range []string{"window", "globalThis", "self"} {
			if declared29b(code, outer) {
				continue
			}
			for _, inner := range []string{"window", "globalThis", "self"} {
				if declared29b(code, inner) {
					continue
				}
				code = rewrite29b(code, regexcache.MustCompile(
					outer+`\s*\.\s*`+inner+`\b`),
					func(sub []string) string { return "window" })
			}
		}
		if !declared29b(code, "Reflect") {
			code = reflectForms29c(code, "")
			for _, g := range []string{"window", "globalThis", "self"} {
				if !declared29b(code, g) {
					code = reflectForms29c(code, g)
				}
			}
		}
		code = destructure29c(code)
		code = rewrite29b(code, multiDeclRe29c,
			func(sub []string) string {
				parts := strings.Split(sub[2], ",")
				for i := range parts {
					parts[i] = strings.TrimSpace(parts[i])
				}
				return sub[1] + " " +
					strings.Join(parts, ";"+sub[1]+" ") + sub[3]
			})
		code = assign29c(code)
		code = rewrite29b(code, parenDeclRe29c,
			func(sub []string) string {
				return sub[1] + " " + sub[2] + "=" +
					stripSpace29c(sub[3])
			})
		code = rewrite29b(code, doubleParenRe29c,
			func(sub []string) string {
				return stripSpace29c(sub[1])
			})
		code = concat29c(code)
		code = bracketFold29c(code)
		if code == before {
			break
		}
	}
	return code
}
