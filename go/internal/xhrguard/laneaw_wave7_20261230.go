package xhrguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Lane AW wave7 (2026-12-30): residuals a browser runs
// identically to the plain open()/withCredentials
// shapes — spread open arguments (x.open(...['GET',url]),
// x.open('GET',...[url]), and a spread argument-array
// alias const a=[...]; x.open(...a)) and the credential
// flag installed via Object/Reflect.defineProperty(x,
// 'withCredentials',{value:true}) / defineProperties.
// The defineProperty form folds to the plain assignment
// at the same position, so last-assignment-wins ordering
// (a later {value:false} clears) is judged by the
// existing credential pass. Shadowed/foreign Object or
// Reflect, a dynamic spread and a reassigned array alias
// stay inert. (Eval alias already folded by the
// 2026-12-30 pass.)

var (
	wave7SpreadOpenRe = regexp.MustCompile(
		`(\.\s*open\s*\(\s*)\.\.\.\s*\[([^\[\]]*)\]\s*(,|\))`)
	wave7SpreadTailRe = regexp.MustCompile(
		`(\.\s*open\s*\([^()]*,\s*)\.\.\.\s*\[([^\[\]]*)\]\s*(\))`)
	wave7ArrayDefRe = regexp.MustCompile(
		`(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[([^\[\]]*)\]`)
	wave7DefineRe = regexp.MustCompile(
		`(Object|Reflect)\s*\.\s*defineProperty\s*\(\s*(` + chainPat +
			`)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*,\s*\{([^{}]*)\}\s*\)`)
	wave7DefinePropsRe = regexp.MustCompile(
		`(Object)\s*\.\s*defineProperties\s*\(\s*(` + chainPat +
			`)\s*,\s*\{\s*withCredentials\s*:\s*\{([^{}]*)\}`)
	wave7ValueRe = regexp.MustCompile(`\bvalue\s*:\s*([^,}]+)`)
	wave7PlaceRe = regexp.MustCompile("\x01([0-9]+)\x02")
	wave7DeclRe  = map[string]*regexp.Regexp{}
)

func wave7Declared(code, name string) bool {
	re, ok := wave7DeclRe[name]
	if !ok {
		re = regexcache.MustCompile(`\b(?:const|let|var|function|class)\s+` + name + `\b`)
		wave7DeclRe[name] = re
	}
	return re.MatchString(code)
}

func wave7XhrRewrite(code string, literals []string) string {
	// Spread argument-array alias first, so it becomes
	// the literal spread form folded just below.
	defs := map[string][]int{}
	inners := map[string]string{}
	for _, m := range wave7ArrayDefRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		defs[name] = append(defs[name], m[1])
		inners[name] = code[m[4]:m[5]]
	}
	for name, ends := range defs {
		if len(ends) != 1 {
			continue
		}
		useRe := regexcache.MustCompile(`(\.\s*open\s*\(\s*)\.\.\.\s*` +
			regexp.QuoteMeta(name) + `\b`)
		// Position-aware pass: use after def, no reassignment.
		var out strings.Builder
		last := 0
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] < ends[0] {
				continue
			}
			segment := code[ends[0]:m[0]]
			reassign := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*(?:\+=|-=|\*=|/=|%=|=(?:[^=>]|$)|[+][+]|--)`)
			bad := false
			for _, r := range reassign.FindAllStringIndex(segment, -1) {
				if r[0] == 0 || segment[r[0]-1] != '.' {
					bad = true
				}
			}
			if bad {
				continue
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(code[m[2]:m[3]] + "...[" + inners[name] + "]")
			last = m[1]
		}
		out.WriteString(code[last:])
		code = out.String()
	}
	code = wave7SpreadOpenRe.ReplaceAllString(code, "${1}${2}${3}")
	code = wave7SpreadTailRe.ReplaceAllString(code, "${1}${2}${3}")

	fold := func(owner, receiver, descriptor string) (string, bool) {
		if wave7Declared(code, owner) {
			return "", false
		}
		vm := wave7ValueRe.FindStringSubmatch(descriptor)
		if vm == nil {
			return "", false
		}
		return receiver + ".withCredentials=(" +
			strings.TrimSpace(vm[1]) + ")", true
	}
	replace := func(re *regexp.Regexp, keyGroup int) {
		var out strings.Builder
		last := 0
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if m[0] > 0 && (isIdentByte(code[m[0]-1]) || code[m[0]-1] == '.') {
				continue
			}
			owner := code[m[2]:m[3]]
			receiver := code[m[4]:m[5]]
			descriptor := code[m[2*keyGroup+2]:m[2*keyGroup+3]]
			if keyGroup == 3 {
				key := ""
				for _, p := range wave7PlaceRe.FindAllStringSubmatch(
					code[m[6]:m[7]], -1) {
					key += literalValue(literals, p[1])
				}
				if key != "withCredentials" {
					continue
				}
			}
			repl, ok := fold(owner, receiver, descriptor)
			if !ok {
				continue
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(repl)
			last = m[1]
		}
		out.WriteString(code[last:])
		code = out.String()
	}
	// defineProperty: groups owner, receiver, key, descriptor.
	replace(wave7DefineRe, 3)
	// defineProperties: groups owner, receiver, descriptor.
	replace(wave7DefinePropsRe, 2)
	return code
}
