package protocolhandlerguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Review 2026-12-29b (second pass): the same API reached
// through an alias chain (const a = navigator; const
// b = a; b.…), Reflect.get (including through a Reflect
// or Reflect.get alias), a named frame
// (frames.<name>.…, window.frames['<name>'].…, an alias
// taken from one) or a computed member (parenthesised,
// array-wrapped, +-concatenated or key-alias spellings:
// navigator[('vib'+'rate')], navigator[k]) inventories
// like the direct form. lexJSStringEvalE lexes as
// lexJSStringEvalD does, then normalises those spellings
// in the lexed code before the existing patterns judge
// it: computed members and Reflect.get fold to dot form,
// a frame chain folds to the window spelling, and a
// proven alias is substituted at its uses. A lookalike
// receiver stays a lookalike (foo.… is never rewritten
// to a global), a locally bound Reflect/frames/top/
// parent/opener is not folded, an alias or key that is
// reassigned, redeclared or shadowed by a parameter is
// not substituted, and inert text never reaches here
// (literals are placeholders).
const (
	identE = `[A-Za-z_$][A-Za-z0-9_$]*`
	chainE = identE + `(?:\s*\.\s*` + identE +
		`|\s*\[\s*[0-9]+\s*\])*`
	termE = `(?:` + "\x01[0-9]+\x02" + `|` + identE + `)`
	keyE  = `(?:\(\s*){0,2}` + termE +
		`(?:\s*\+\s*` + termE + `)*(?:\s*\)){0,2}`
)

var (
	identOnlyReE = regexp.MustCompile(`^` + identE + `$`)
	chainOnlyReE = regexp.MustCompile(`^` + chainE + `$`)
	termReE      = regexp.MustCompile(termE)
	// A computed member: [key], [(key)], [['key']] where
	// key is a literal / key-alias +-concatenation.
	computedReE = regexp.MustCompile(
		`\[\s*(?:\[\s*)?(` + keyE + `)\s*(?:\]\s*)?\]`)
	reflectGetReE = regexp.MustCompile(
		`(?:(?:window|globalThis|self)\s*\.\s*)?Reflect` +
			`\s*\.\s*get\s*\(\s*(?:\(\s*){0,2}(` + chainE +
			`)(?:\s*\)){0,2}\s*,\s*(` + keyE +
			`)\s*(?:,[^()]*)?\)`)
	frameChainReE = regexp.MustCompile(
		`\b(window|globalThis|self|top|parent|frames|opener)` +
			`((?:\s*\.\s*` + identE +
			`|\s*\[\s*[0-9]+\s*\])*)`)
	assignHeadReE = regexp.MustCompile(
		`(?:^|[;,{(\n])\s*(?:(const|let|var)\s+)?(` +
			identE + `)\s*=\s*`)
	destructureReE = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s*|\(\s*)\{([^{}]*)\}\s*=\s*` +
			`(?:await\s*)?(?:\(\s*)?(` + chainE + `)`)
	arrayDestructureReE = regexp.MustCompile(
		`\b(?:const|let|var)\s*\[([^\]]*)\]\s*=\s*\[([^\]]*)\]`)
)

// knownPropE are the window properties this lane's
// guards judge; a frame chain folds only before one of
// them (or standing alone as an alias value).
var knownPropE = map[string]bool{
	"navigator": true, "document": true, "Reflect": true,
	"PresentationRequest": true, "Accelerometer": true,
	"Gyroscope": true, "AmbientLightSensor": true,
	"Magnetometer": true, "LinearAccelerationSensor": true,
	"GravitySensor": true, "AbsoluteOrientationSensor": true,
	"RelativeOrientationSensor": true,
	"SpeechRecognition":         true, "webkitSpeechRecognition": true,
	"speechSynthesis": true, "SyncManager": true,
	"PeriodicSyncManager": true, "WakeLockSentinel": true,
}

var objectPropE = map[string]bool{
	"navigator": true, "document": true, "Reflect": true,
	"presentation": true, "serial": true, "usb": true,
	"wakeLock": true, "pushManager": true, "sync": true,
	"periodicSync": true, "serviceWorker": true,
	"speechSynthesis": true, "PresentationRequest": true,
	"Accelerometer": true, "Gyroscope": true,
	"AmbientLightSensor": true, "Magnetometer": true,
	"LinearAccelerationSensor": true, "GravitySensor": true,
	"AbsoluteOrientationSensor": true,
	"RelativeOrientationSensor": true,
	"SpeechRecognition":         true, "webkitSpeechRecognition": true,
	"SyncManager": true, "PeriodicSyncManager": true,
	"WakeLockSentinel": true,
}

func lexJSStringEvalE(snippet string) (string, []string) {
	code, literals := lexJSStringEvalD(snippet)
	for i := 0; i < 6; i++ {
		next := foldComputedE(normalizeF(code, literals), literals)
		next = foldReflectGetE(next, literals)
		next = foldNamedFramesE(next)
		next = substituteAliasesE(next, literals)
		next = foldCallApplyE(next)
		if next == code {
			break
		}
		code = next
	}
	return code, literals
}

// resolveKeyE evaluates a literal / key-alias
// +-concatenation to an identifier, or reports false.
func resolveKeyE(expr string, code string,
	literals []string) (string, bool) {
	keys := stringAliasesE(code, literals)
	var b strings.Builder
	for _, term := range termReE.FindAllString(expr, -1) {
		if strings.HasPrefix(term, "\x01") {
			n, err := strconv.Atoi(term[1 : len(term)-1])
			if err != nil || n < 0 || n >= len(literals) {
				return "", false
			}
			b.WriteString(literals[n])
		} else if v, ok := keys[term]; ok {
			b.WriteString(v)
		} else {
			return "", false
		}
	}
	if !identOnlyReE.MatchString(b.String()) {
		return "", false
	}
	return b.String(), true
}

// stringAliasesE collects names bound once to a literal
// string (or a +-concatenation / copy of one) and never
// reassigned or shadowed: const k = 'vibrate';
// const j = k.
func stringAliasesE(code string,
	literals []string) map[string]string {
	type bind struct {
		name, rhs string
		at        int
	}
	var binds []bind
	for _, m := range assignHeadReE.FindAllStringSubmatchIndex(code, -1) {
		if inDestructurePatternE(code, m[0]) {
			continue
		}
		rest := code[m[1]:]
		end := strings.IndexAny(rest, ";,)\n]}")
		if end < 0 {
			end = len(rest)
		}
		binds = append(binds, bind{code[m[4]:m[5]],
			strings.TrimSpace(rest[:end]), m[0]})
	}
	out := map[string]string{}
	for _, bd := range binds {
		if _, dup := out[bd.name]; dup ||
			assignedCountE(code, bd.name) != 1 ||
			paramShadowedE(code, bd.name) {
			delete(out, bd.name)
			continue
		}
		var b strings.Builder
		ok := true
		terms := termReE.FindAllString(bd.rhs, -1)
		// The RHS must be nothing but terms joined by +.
		if len(terms) == 0 ||
			termReE.ReplaceAllString(bd.rhs, "") !=
				strings.Repeat("+", len(terms)-1) &&
				strings.Trim(termReE.ReplaceAllString(
					bd.rhs, ""), " \t()+") != "" {
			ok = false
		}
		for _, term := range terms {
			if strings.HasPrefix(term, "\x01") {
				n, err := strconv.Atoi(term[1 : len(term)-1])
				if err != nil || n < 0 || n >= len(literals) {
					ok = false
					break
				}
				b.WriteString(literals[n])
			} else if v, seen := out[term]; seen {
				b.WriteString(v)
			} else {
				ok = false
				break
			}
		}
		if ok && b.Len() > 0 {
			out[bd.name] = b.String()
		}
	}
	return out
}

// assignedCountE counts plain assignments to name
// (declaration included; ==, === and => excluded).
func assignedCountE(code, name string) int {
	re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
		`\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|\*\*=|<<=|>>=|>>>=` +
		`|&=|\|=|\^=|\?\?=|\|\|=|&&=|=)`)
	n := 0
	for _, m := range re.FindAllStringIndex(code, -1) {
		if m[0] > 0 && code[m[0]-1] == '.' {
			continue
		}
		if code[m[1]-1] == '=' && m[1] < len(code) &&
			(code[m[1]] == '=' || code[m[1]] == '>') {
			continue
		}
		n++
	}
	return n
}

// paramShadowedE reports whether name is bound as a
// function/arrow/catch parameter anywhere in the
// snippet; such a name is not substituted (conservative:
// an outer alias of the same name stays unproven inside
// that scope, and the direct patterns still judge it).
func paramShadowedE(code, name string) bool {
	word := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	for _, re := range []*regexp.Regexp{
		regexcache.MustCompile(`\bfunction\s*\*?\s*(?:` + identE +
			`)?\s*\(([^()]*)\)`),
		regexcache.MustCompile(`\(([^()]*)\)\s*=>`),
		regexcache.MustCompile(`\bcatch\s*\(([^()]*)\)`),
	} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if word.MatchString(m[1]) {
				return true
			}
		}
	}
	return regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
		`\s*=>`).MatchString(code)
}

// headShadowedE reports whether a global/frame head name
// is bound locally: declared, plainly assigned, taken
// by destructuring or for-of/in, or (for the frame
// names, not window/globalThis/self, where an
// IIFE-passed global stays live) a parameter.
func headShadowedE(code, name string) bool {
	q := regexp.QuoteMeta(name)
	for _, p := range []string{
		`\b(?:const|let|var|function|class)\s*\*?\s*` + q + `\b`,
		`\b(?:const|let|var)\s*[\[{][^\]}]*\b` + q + `\b`,
		`(?:^|[;,{])\s*` + q + `\s*=(?:[^=>]|$)`,
		`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?` + q +
			`\s+(?:of|in)\b`,
		`\bimport\s+` + q + `\b`,
	} {
		if regexcache.MustCompile(p).MatchString(code) {
			return true
		}
	}
	switch name {
	case "top", "parent", "frames", "opener", "Reflect":
		return paramShadowedE(code, name)
	}
	return false
}

// foldComputedE folds a computed member whose key is
// provably a literal identifier to dot form. The
// bracket must follow an expression (identifier, ), ]
// or a literal), so an array literal stays an array.
func foldComputedE(code string, literals []string) string {
	// An array-wrapped key, obj[['prop']], reaches here
	// as obj[.prop] (the lexer folded the inner bracket
	// member); fold that spelling too.
	code = regexcache.MustCompile(`\[\s*\.\s*(`+identE+
		`)\s*\]`).ReplaceAllString(code, ".$1")
	matches := computedReE.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last {
			continue
		}
		prev := byte(0)
		for i := m[0] - 1; i >= 0; i-- {
			if code[i] != ' ' && code[i] != '\t' {
				prev = code[i]
				break
			}
		}
		if !(isIdentByte(prev) || prev == ')' || prev == ']' ||
			prev == 0x02) {
			continue
		}
		prop, ok := resolveKeyE(code[m[2]:m[3]], code, literals)
		if !ok {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString("." + prop)
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// foldReflectGetE folds Reflect.get(obj, 'prop') to
// obj.prop. A locally bound Reflect is not folded, and
// neither is a member lookalike (foo.Reflect.get).
func foldReflectGetE(code string, literals []string) string {
	if headShadowedE(code, "Reflect") {
		return code
	}
	matches := reflectGetReE.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last || !boundaryBefore(code, m[0]) {
			continue
		}
		prop, ok := resolveKeyE(code[m[4]:m[5]], code, literals)
		if !ok {
			continue
		}
		obj := normalizeChainE(code, code[m[2]:m[3]])
		out.WriteString(code[last:m[0]])
		out.WriteString(obj + "." + prop)
		// A bare Reflect.get(navigator, 'share') as a
		// statement is itself the share shape; keep it
		// a call spelling. An assigned or returned get
		// stays a plain member for the alias logic.
		if prop == "share" || prop == "canShare" {
			prev := byte(0)
			for i := m[0] - 1; i >= 0; i-- {
				if code[i] != ' ' && code[i] != '\t' {
					prev = code[i]
					break
				}
			}
			next := strings.TrimLeft(code[m[1]:], " \t")
			if (prev == 0 || prev == ';' || prev == '{' ||
				prev == '}' || prev == '(') &&
				!strings.HasPrefix(next, "(") &&
				!strings.HasPrefix(next, ".") &&
				!strings.HasPrefix(next, "[") {
				out.WriteString("()")
			}
		}
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// foldNamedFramesE folds a frame chain (frames,
// frames[0], frames.<name>, top, parent, opener and
// chains of them) before a judged window property, or
// standing alone, to the window spelling.
func foldNamedFramesE(code string) string {
	matches := frameChainReE.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last || !boundaryBefore(code, m[0]) {
			continue
		}
		head := code[m[2]:m[3]]
		if headShadowedE(code, head) {
			continue
		}
		folded, ok := foldFrameChainE(head, code[m[4]:m[5]])
		if !ok {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(folded)
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// foldFrameChainE returns the window spelling of one
// frame chain plus its remaining judged property path.
func foldFrameChainE(head, rest string) (string, bool) {
	segs := []string{head}
	segRe := regexcache.MustCompile(`\.\s*(` + identE +
		`)|\[\s*([0-9]+)\s*\]`)
	for _, s := range segRe.FindAllStringSubmatch(rest, -1) {
		if s[1] != "" {
			segs = append(segs, s[1])
		} else {
			segs = append(segs, "["+s[2]+"]")
		}
	}
	j := 1
	hasFrame := head == "top" || head == "parent" ||
		head == "frames" || head == "opener"
	for j < len(segs) {
		seg := segs[j]
		switch {
		case strings.HasPrefix(seg, "["):
			hasFrame = true
			j++
		case seg == "top" || seg == "parent" ||
			seg == "frames" || seg == "opener":
			hasFrame = true
			j++
		case seg == "window" || seg == "self" ||
			seg == "globalThis":
			j++
		case segs[j-1] == "frames" && !knownPropE[seg] &&
			(j+1 == len(segs) || knownPropE[segs[j+1]] ||
				segs[j+1] == "top" || segs[j+1] == "parent" ||
				segs[j+1] == "frames" ||
				segs[j+1] == "opener" ||
				strings.HasPrefix(segs[j+1], "[")):
			// Named frame: frames.<name>, where <name>
			// is not itself a judged property and what
			// follows is one (or another frame step).
			hasFrame = true
			j++
		default:
			goto done
		}
	}
done:
	if !hasFrame {
		// window/globalThis/self alone (or chained
		// through each other) is already judged as
		// written, shadow checks included.
		return "", false
	}
	if j < len(segs) && !knownPropE[segs[j]] {
		return "", false
	}
	var b strings.Builder
	b.WriteString("window")
	for _, seg := range segs[j:] {
		if strings.HasPrefix(seg, "[") {
			b.WriteString(seg)
		} else {
			b.WriteString("." + seg)
		}
	}
	return b.String(), true
}

// normalizeChainE folds a frame-chain prefix of a
// member chain to window (frames.<name>.navigator ->
// window.navigator); other chains are unchanged.
func normalizeChainE(code, chain string) string {
	m := frameChainReE.FindStringSubmatchIndex(chain)
	if m == nil || m[0] != 0 {
		return chain
	}
	head := chain[m[2]:m[3]]
	if headShadowedE(code, head) {
		return chain
	}
	if folded, ok := foldFrameChainE(head, chain[m[4]:m[5]]); ok {
		return folded + chain[m[1]:]
	}
	return chain
}

type aliasE struct {
	name, rhs string
	rhsEnd    int
}

// collectAliasesE collects proven aliases in order: a
// name bound once to a member chain (await / parentheses
// / .bind(…) stripped, a frame prefix folded, an
// earlier alias head resolved), to a destructured
// property of one, or to an array-literal element.
// Redeclared, reassigned-at-binding or
// parameter-shadowed names are dropped.
// inDestructurePatternE reports whether pos lies in a
// destructuring pattern, where name = default is a
// default value, not an assignment to name.
func inDestructurePatternE(code string, pos int) bool {
	re := regexcache.MustCompile(
		`\b(?:const|let|var)\s*[\[{][^\]}]*[\]}]\s*=`)
	for _, m := range re.FindAllStringIndex(code, -1) {
		if pos >= m[0] && pos < m[1] {
			return true
		}
	}
	return false
}

func collectAliasesE(code string, literals []string) []aliasE {
	type event struct {
		at    int
		names []string
		rhs   []string
		end   int
	}
	var events []event
	for _, m := range assignHeadReE.FindAllStringSubmatchIndex(code, -1) {
		if inDestructurePatternE(code, m[0]) {
			continue
		}
		rhs, end, ok := parseChainRHSE(code, m[1])
		if !ok {
			continue
		}
		events = append(events, event{m[0],
			[]string{code[m[4]:m[5]]}, []string{rhs}, end})
	}
	for _, m := range destructureReE.FindAllStringSubmatchIndex(code, -1) {
		base := code[m[4]:m[5]]
		var names, rhs []string
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			entry = strings.TrimSpace(entry)
			prop, alias := entry, entry
			if i := strings.Index(entry, ":"); i >= 0 {
				prop = strings.TrimSpace(entry[:i])
				alias = strings.TrimSpace(entry[i+1:])
			}
			if strings.HasPrefix(prop, "\x01") {
				if v, ok := resolveKeyE(prop, code, literals); ok {
					prop = v
				}
			}
			if strings.Contains(alias, "=") {
				continue // a default value: not proven
			}
			// Only object/ctor properties are recorded:
			// an extracted method (const {requestDevice}
			// = navigator.usb) is deliberately not
			// counted by some guards, and the direct
			// destructuring patterns judge the rest.
			if objectPropE[prop] &&
				identOnlyReE.MatchString(alias) {
				names = append(names, alias)
				rhs = append(rhs, base+"."+prop)
			}
		}
		if len(names) > 0 {
			events = append(events, event{m[0], names, rhs, m[1]})
		}
	}
	for _, m := range arrayDestructureReE.FindAllStringSubmatchIndex(code, -1) {
		names := strings.Split(code[m[2]:m[3]], ",")
		values := strings.Split(code[m[4]:m[5]], ",")
		var ns, rhs []string
		for i := range names {
			if i >= len(values) {
				break
			}
			name := strings.TrimSpace(names[i])
			value := strings.TrimSpace(values[i])
			if identOnlyReE.MatchString(name) &&
				chainOnlyReE.MatchString(value) {
				ns = append(ns, name)
				rhs = append(rhs, value)
			}
		}
		if len(ns) > 0 {
			events = append(events, event{m[0], ns, rhs, m[1]})
		}
	}
	sort.Slice(events, func(i, j int) bool {
		return events[i].at < events[j].at
	})
	seen := map[string]bool{}
	invalid := map[string]bool{}
	byName := map[string]aliasE{}
	var out []aliasE
	for _, ev := range events {
		for i, name := range ev.names {
			if seen[name] || invalid[name] {
				invalid[name] = true
				continue
			}
			seen[name] = true
			if paramShadowedE(code, name) {
				invalid[name] = true
				continue
			}
			rhs := normalizeChainE(code, ev.rhs[i])
			// Resolve an earlier alias head: const b = a
			// and const pm = reg.pushManager where reg
			// is itself a proven alias, provided the
			// head was not reassigned in between.
			head := rhs
			if i := strings.IndexAny(rhs, ".["); i >= 0 {
				head = rhs[:i]
			}
			if prev, ok := byName[head]; ok && head != name {
				if reassignedE(code, head, prev.rhsEnd, ev.at) {
					// The source was rebound before
					// this copy, so the copy is not
					// proven to hold the chain.
					invalid[name] = true
					continue
				}
				rhs = prev.rhs + rhs[len(head):]
			}
			a := aliasE{name, rhs, ev.end}
			byName[name] = a
			out = append(out, a)
		}
	}
	kept := out[:0]
	for _, a := range out {
		if !invalid[a.name] {
			kept = append(kept, a)
		}
	}
	return kept
}

// parseChainRHSE parses a member-chain RHS at pos:
// optional await, parentheses, a chain, an optional
// call, and an optional .bind(…) (dropped: the bound
// function is the same API). The next token must end
// the binding (;, ,, ), ], } or a || / ?? fallback).
func parseChainRHSE(code string, pos int) (string, int, bool) {
	rest := code[pos:]
	rest = strings.TrimLeft(rest, " \t")
	rest = strings.TrimPrefix(rest, "await")
	rest = strings.TrimLeft(rest, " \t")
	for strings.HasPrefix(rest, "(") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	loc := regexcache.MustCompile(`^` + chainE).FindStringIndex(rest)
	if loc == nil {
		return "", 0, false
	}
	rhs := rest[:loc[1]]
	rest = rest[loc[1]:]
	// A call RHS keeps its argument list (placeholders
	// included): const reg = await …register(…).
	trimmed := strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(trimmed, "(") &&
		!strings.HasSuffix(rhs, ".bind") {
		if close := matchingParenE(trimmed); close > 0 {
			rhs += trimmed[:close+1]
			rest = trimmed[close+1:]
		}
	}
	if strings.HasSuffix(rhs, ".bind") {
		trimmed = strings.TrimLeft(rest, " \t")
		if strings.HasPrefix(trimmed, "(") {
			if close := matchingParenE(trimmed); close > 0 {
				rhs = strings.TrimSuffix(rhs, ".bind")
				rest = trimmed[close+1:]
			}
		}
	}
	rest = strings.TrimLeft(rest, " \t")
	for strings.HasPrefix(rest, ")") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	if rest != "" && !strings.ContainsRune(";,)]}", rune(rest[0])) &&
		!strings.HasPrefix(rest, "||") &&
		!strings.HasPrefix(rest, "??") &&
		rest[0] != '\n' {
		return "", 0, false
	}
	return rhs, len(code) - len(rest), true
}

func matchingParenE(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// reassignedE reports whether name is rebound in
// code[from:to] (plain/compound assignment, ++/--,
// destructuring or for-of/in).
func reassignedE(code, name string, from, to int) bool {
	if from < 0 {
		from = 0
	}
	if to > len(code) {
		to = len(code)
	}
	if from >= to {
		return false
	}
	segment := code[from:to]
	q := regexp.QuoteMeta(name)
	for _, p := range []string{
		`(?:\+\+|--)\s*` + q + `\b`,
		`\b` + q + `\s*(?:\+\+|--)`,
		`[\[{][^\]}=]*\b` + q + `\b[^\]}=]*[\]}]\s*=`,
		`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?` + q +
			`\s+(?:of|in)\b`,
	} {
		if regexcache.MustCompile(p).MatchString(segment) {
			return true
		}
	}
	re := regexcache.MustCompile(`\b` + q +
		`\s*(?:\?\?|&&|\|\||\*\*|<<|>>>|>>|[+\-*/%&|^])?=`)
	for _, m := range re.FindAllStringIndex(segment, -1) {
		if m[0] > 0 && segment[m[0]-1] == '.' {
			continue
		}
		if m[1] < len(segment) &&
			(segment[m[1]] == '=' || segment[m[1]] == '>') {
			continue
		}
		return true
	}
	return false
}

// substituteAliasesE replaces each proven alias at its
// uses (after its binding, not a member name or object
// key, not after a reassignment) with the chain it was
// bound to, so the existing patterns judge the chain.
func substituteAliasesE(code string, literals []string) string {
	for _, a := range collectAliasesE(code, literals) {
		// Re-find the binding in the current text: an
		// earlier substitution may have shifted offsets
		// or rewritten this alias's own RHS.
		rhsEnd := -1
		for _, b := range collectAliasesE(code, literals) {
			if b.name == a.name {
				rhsEnd = b.rhsEnd
				a.rhs = b.rhs
				break
			}
		}
		if rhsEnd < 0 || a.rhs == a.name {
			continue
		}
		useRe := regexcache.MustCompile(`\b` +
			regexp.QuoteMeta(a.name) + `\b`)
		matches := useRe.FindAllStringIndex(code, -1)
		var out strings.Builder
		last := 0
		changed := false
		for _, m := range matches {
			if m[0] <= rhsEnd ||
				reassignedE(code, a.name, rhsEnd, m[0]) {
				continue
			}
			prev := byte(0)
			for i := m[0] - 1; i >= 0; i-- {
				if code[i] != ' ' && code[i] != '\t' {
					prev = code[i]
					break
				}
			}
			if prev == '.' {
				continue
			}
			next := strings.TrimLeft(code[m[1]:], " \t")
			if strings.HasPrefix(next, ":") &&
				(prev == '{' || prev == ',') {
				continue // object key, not a use
			}
			// A binding target is not a use: assignment
			// or compound assignment, ++/--, a
			// destructuring/shorthand slot, or a
			// for-of/in target.
			if regexcache.MustCompile(
				`^(?:\?\?|&&|\|\||\*\*|<<|>>>|>>|`+
					`[+\-*/%&|^])?=`).MatchString(next) &&
				!strings.HasPrefix(next, "==") &&
				!strings.HasPrefix(next, "=>") {
				continue
			}
			if strings.HasPrefix(next, "++") ||
				strings.HasPrefix(next, "--") ||
				((prev == '{' || prev == ',' || prev == '[') &&
					(strings.HasPrefix(next, "}") ||
						strings.HasPrefix(next, "]") ||
						strings.HasPrefix(next, ","))) ||
				(prev == '(' &&
					(strings.HasPrefix(next, "of ") ||
						strings.HasPrefix(next, "in "))) {
				continue
			}
			// ++alias / --alias rebinds it.
			if m[0] >= 2 && (code[m[0]-2:m[0]] == "++" ||
				code[m[0]-2:m[0]] == "--") {
				continue
			}
			// A bare call of an extracted method is
			// judged by the direct alias patterns
			// (some guards count it, some deliberately
			// do not); only construction substitutes.
			if strings.HasPrefix(next, "(") {
				before := strings.TrimRight(code[:m[0]],
					" \t\n")
				if !strings.HasSuffix(before, "new") &&
					!strings.HasPrefix(a.rhs, "Reflect.") &&
					!strings.Contains(a.rhs, ".Reflect.") {
					continue
				}
			}
			// A service-worker registration alias is
			// tracked by name downstream; substitute
			// it only into a copy binding, where the
			// copy then tracks the same way.
			if strings.Contains(a.rhs, ".serviceWorker.") ||
				strings.Contains(a.rhs, "(") {
				copyBinding := prev == '=' &&
					(next == "" ||
						strings.ContainsRune(";,)]}",
							rune(next[0]))) &&
					(!strings.Contains(a.rhs, "(") ||
						strings.HasSuffix(a.rhs, ")"))
				if !copyBinding {
					continue
				}
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(a.rhs)
			last = m[1]
			changed = true
		}
		if changed {
			out.WriteString(code[last:])
			code = out.String()
		}
	}
	return code
}

// foldCallApplyE folds an extracted method invoked
// through .call/.apply (const s = navigator.share;
// s.call(navigator, …), Reflect.get(…).call(…)) to the
// direct call spelling the existing patterns judge.
// Reflect.apply itself, the string-code globals and a
// member lookalike chain are left alone.
func foldCallApplyE(code string) string {
	re := regexcache.MustCompile(`(` + chainE +
		`)\s*\.\s*(call|apply)\s*\(`)
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last || !boundaryBefore(code, m[0]) {
			continue
		}
		chain := code[m[2]:m[3]]
		kind := code[m[4]:m[5]]
		seg := chain
		if i := strings.LastIndex(chain, "."); i >= 0 {
			seg = strings.TrimSpace(chain[i+1:])
		}
		switch seg {
		case "Reflect", "eval", "Function", "setTimeout",
			"setInterval", "call", "apply", "bind":
			continue
		}
		open := m[1] - 1
		close := matchingParenE(code[open:])
		if close < 0 {
			continue
		}
		close += open
		args := splitTopLevelE(code[open+1 : close])
		var kept string
		if kind == "call" {
			if len(args) > 1 {
				kept = strings.Join(args[1:], ",")
			}
		} else {
			if len(args) < 2 {
				kept = ""
			} else if a := strings.TrimSpace(args[1]); strings.HasPrefix(a, "[") &&
				strings.HasSuffix(a, "]") {
				kept = a[1 : len(a)-1]
			} else {
				continue
			}
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(chain + "(" + kept + ")")
		last = close + 1
	}
	out.WriteString(code[last:])
	return out.String()
}

// splitTopLevelE splits an argument list on commas at
// nesting depth zero.
func splitTopLevelE(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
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
