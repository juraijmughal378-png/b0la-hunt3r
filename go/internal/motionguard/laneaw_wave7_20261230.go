package motionguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strings"
)

// Lane AW wave7 (2026-12-30): residuals a browser runs
// identically to the direct shapes — an event name held
// in a string alias (const e='devicemotion';
// addEventListener(e,f)), an eval alias (const e=eval;
// e('...'), folded to eval before string-eval expansion),
// a spread listener-argument alias (const a=[...];
// addEventListener(...a)), and a handler installed via
// Object/Reflect.defineProperty(window,'ondevicemotion',
// {value:f}) / defineProperties. Reassigned, use-before-
// def, foreign-owner and shadowed forms stay inert via
// the same alias validity checks as the 29b pass.

var (
	wave7ArrayDefRe = regexp.MustCompile(
		`(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[([^\[\]]*)\]`)
	wave7DefineRe = regexp.MustCompile(
		`(Object|Reflect)\s*\.\s*defineProperty\s*\(\s*(?:window|globalThis|self)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*,\s*\{([^{}]*)\}\s*\)`)
	wave7DefinePropsRe = regexp.MustCompile(
		`(Object)\s*\.\s*defineProperties\s*\(\s*(?:window|globalThis|self)\s*,\s*\{\s*(on(?:devicemotion|deviceorientationabsolute|deviceorientation))\s*:\s*\{([^{}]*)\}`)
	wave7ValueRe = regexp.MustCompile(`\bvalue\s*:\s*([^,}]+)`)
)

func wave7MotionRewrite(code string, literals []string) string {
	code = wave7DefineProperty(code, literals)
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	aliases := collectAliases29b(code, literals)
	for name, def := range aliases {
		isEvent := def.isStr && (def.path == "devicemotion" ||
			def.path == "deviceorientation" ||
			def.path == "deviceorientationabsolute")
		isEval := !def.isStr && (def.path == "eval" ||
			def.path == "window.eval" || def.path == "globalThis.eval" ||
			def.path == "self.eval") && !declared29b(code, "eval")
		if !isEvent && !isEval {
			continue
		}
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if m[0] == def.namePos || !useValid29b(code, name, def.defEnd, m[0]) {
				continue
			}
			if m[0] > 0 && !boundaryBefore(code, m[0]) {
				continue
			}
			before := strings.TrimSpace(code[:m[0]])
			after := strings.TrimSpace(code[m[1]:])
			switch {
			case isEvent && (strings.HasSuffix(before, "addEventListener(") ||
				strings.HasSuffix(before, "addEventListener(...[")):
				edits = append(edits, edit{m[0], m[1], def.expr})
			case isEval && (strings.HasPrefix(after, "(") ||
				strings.HasPrefix(after, ".call") ||
				strings.HasPrefix(after, ".apply")):
				edits = append(edits, edit{m[0], m[1], "eval"})
			}
		}
	}
	// Spread listener-argument alias: addEventListener(...a)
	// where a is a single array-literal definition whose
	// first element is a motion/orientation event name.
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
		inner := strings.TrimSpace(inners[name])
		pm := placeholderRe.FindStringSubmatch(inner)
		if pm == nil || !strings.HasPrefix(inner, "\x01") {
			continue
		}
		switch literalValue(literals, pm[1]) {
		case "devicemotion", "deviceorientation", "deviceorientationabsolute":
		default:
			continue
		}
		useRe := regexcache.MustCompile(`\.\.\.\s*` + regexp.QuoteMeta(name) + `\b`)
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if !useValid29b(code, name, ends[0], m[0]) {
				continue
			}
			if before := strings.TrimSpace(code[:m[0]]); strings.HasSuffix(before, "addEventListener(") {
				edits = append(edits, edit{m[0], m[1], "...[" + inners[name] + "]"})
			}
		}
	}
	if len(edits) == 0 {
		return code
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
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

// wave7DefineProperty folds a handler installed on the
// global object via defineProperty/defineProperties to
// the plain on<event>= assignment shape, unless the
// descriptor value is plainly null/undefined/false/0 or
// Object/Reflect is shadowed or foreign-owned.
func wave7DefineProperty(code string, literals []string) string {
	fold := func(owner, prop, descriptor string) (string, bool) {
		if declared29b(code, owner) {
			return "", false
		}
		switch prop {
		case "ondevicemotion", "ondeviceorientation",
			"ondeviceorientationabsolute":
		default:
			return "", false
		}
		vm := wave7ValueRe.FindStringSubmatch(descriptor)
		if vm == nil {
			return "", false
		}
		switch strings.TrimSpace(vm[1]) {
		case "null", "undefined", "false", "0", "":
			return "", false
		}
		return "window." + prop + "=f", true
	}
	code = rewrite29b(code, wave7DefineRe, func(sub []string) string {
		prop := ""
		for _, p := range placeholderRe.FindAllStringSubmatch(sub[2], -1) {
			prop += literalValue(literals, p[1])
		}
		if repl, ok := fold(sub[1], prop, sub[3]); ok {
			return repl
		}
		return sub[0]
	})
	code = rewrite29b(code, wave7DefinePropsRe, func(sub []string) string {
		if repl, ok := fold(sub[1], sub[2], sub[3]); ok {
			return repl
		}
		return sub[0]
	})
	return code
}
