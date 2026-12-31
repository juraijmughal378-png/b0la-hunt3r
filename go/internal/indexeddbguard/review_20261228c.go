package indexeddbguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strconv"
)

// Third-pass normalisation (2026-12-28): spellings a
// browser executes identically to the direct shapes the
// scanner already inventories are folded to those shapes
// before matching — Reflect.get(obj, 'prop') to
// obj.prop, a single-element array destructure
// [a] = [expr] to a = expr (so alias tracking and
// reassignment invalidation apply unchanged), a
// sequence-expression receiver (0, recv) to (recv), and
// a tagged-template invocation method`...` to
// method(...). Anything else is left byte-identical.

var (
	reviewCReflectGetRe = regexp.MustCompile(
		`\bReflect\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\[\s*[0-9]+\s*\])*|\x01[0-9]+\x02))?\s*\)`)
	reviewCArrayDestructureRe = regexp.MustCompile(
		`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*([^\[\]]*?)\s*\]`)
	reviewCSequenceRe      = regexp.MustCompile(`\(\s*(?:0|void\s+0)\s*,\s*`)
	reviewCParenReceiverRe = regexp.MustCompile(
		`\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\)\s*\.`)
	reviewCTaggedRe = regexp.MustCompile(
		`\b(open|deleteDatabase|databases)(\x01[0-9]+\x02)`)
	reviewCPlaceholderRe   = regexp.MustCompile("\x01([0-9]+)\x02")
	reviewCIdentRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	reviewCReflectShadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Reflect\b|\bimport\s+(?:\{[^}]*\bReflect\b|Reflect\b)|\([^)]*\bReflect\b[^)]*\)\s*=>|\bReflect\s*=>`)
)

func reviewCNormalize(code string, literals []string) string {
	if !reviewCReflectShadowRe.MatchString(code) {
		code = h29cNormalizeReflectAliases(code)
		code = reviewCReflectGetRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := reviewCReflectGetRe.FindStringSubmatch(m)
			name := ""
			for _, p := range reviewCPlaceholderRe.FindAllStringSubmatch(sub[2], -1) {
				n, err := strconv.Atoi(p[1])
				if err != nil || n < 0 || n >= len(literals) {
					return m
				}
				name += literals[n]
			}
			if !reviewCIdentRe.MatchString(name) {
				return m
			}
			return sub[1] + "." + name
		})
	}
	code = reviewCRewrite(code, reviewCArrayDestructureRe,
		func(sub []string) string { return sub[1] + "=" + sub[2] })
	code = reviewCRewrite(code, reviewCSequenceRe,
		func(sub []string) string { return "(" })
	code = reviewCParenReceiverRe.ReplaceAllString(code, "$1.")
	code = reviewCTaggedRe.ReplaceAllString(code, "$1($2")
	return code
}

// reviewCRewrite applies re only where the match is not
// glued to a preceding member/index/call expression, so
// foo[g] = [x] and f(0, x) keep their meaning.
func reviewCRewrite(code string, re *regexp.Regexp,
	repl func(sub []string) string) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	out := make([]byte, 0, len(code))
	last := 0
	for _, m := range matches {
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == ')' || prev == ']' ||
				prev == '_' || prev == '$' ||
				prev >= '0' && prev <= '9' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' {
				continue
			}
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = code[m[2*i]:m[2*i+1]]
			}
		}
		out = append(out, code[last:m[0]]...)
		out = append(out, repl(sub)...)
		last = m[1]
	}
	out = append(out, code[last:]...)
	return string(out)
}

// reviewCBoundAliases inventories a bound method taken
// off the API object (const r = recv.method.bind(recv))
// when the bound function is later called. An unbound
// extraction throws in browsers and stays inert, as
// does a bound alias that is never called, called
// before its definition, or reassigned first.
var reviewCBoundMethodRe = regexp.MustCompile(
	`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(((?:window|globalThis|self)\s*\.\s*)?(?:indexedDB|webkitIndexedDB|mozIndexedDB))\s*\.\s*(open|deleteDatabase|databases)\s*\.\s*bind\s*\([^()]*\)`)

func reviewCBoundAliases(code string, live func(qual string) bool,
	emit func(method string)) {
	type def struct {
		end    int
		method string
	}
	defs := map[string][]def{}
	for _, m := range reviewCBoundMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[2]) {
			continue
		}
		qual := ""
		if m[4] >= 0 {
			qual = code[m[4]:m[5]]
		}
		if !live(qual) {
			continue
		}
		alias := code[m[2]:m[3]]
		defs[alias] = append(defs[alias], def{m[1], code[m[8]:m[9]]})
	}
	for alias, ds := range defs {
		callRe := regexcache.MustCompile(regexp.QuoteMeta(alias) +
			`\s*(?:\.\s*(?:call|apply)\s*)?\(`)
		for _, m := range callRe.FindAllStringIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			for _, d := range ds {
				if reviewCUseValid(code, alias, d.end, m[0]) {
					emit(d.method)
					break
				}
			}
		}
	}
}

// reviewCUseValid reports whether a use at useStart can
// still hold the value bound at defEnd.
func reviewCUseValid(code, alias string, defEnd, useStart int) bool {
	if useStart < defEnd {
		return false
	}
	segment := code[defEnd:useStart]
	reassignRe := regexcache.MustCompile(
		`\b` + regexp.QuoteMeta(alias) +
			`\s*(=|\+=|-=|\*=|/=|%=|\+\+|--)` +
			`|\+\+\s*` + regexp.QuoteMeta(alias) + `\b` +
			`|--\s*` + regexp.QuoteMeta(alias) + `\b`)
	for _, m := range reassignRe.FindAllStringSubmatchIndex(segment, -1) {
		if m[0] > 0 && segment[m[0]-1] == '.' {
			continue
		}
		if m[2] >= 0 && segment[m[2]:m[3]] == "=" &&
			m[1] < len(segment) &&
			(segment[m[1]] == '=' || segment[m[1]] == '>') {
			continue
		}
		return false
	}
	return true
}
