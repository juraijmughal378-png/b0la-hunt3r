package credentialguard

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Fourth-pass normalisation (2026-12-30 wave4):
// container/identity alias wrappers a browser evaluates
// to the wrapped object itself — [root][0], an object
// literal read back by its (last, duplicate) key, an
// IIFE returning root, a constant ternary, Object(root)
// and new Proxy(root, {}) with an empty handler — plus
// assignment-form aliases (let x; x = root, an implicit
// global x = root, window.x = root), logical/default
// aliases of a platform root (root || null, root ?? null,
// const [x = root] = []) and indirect string-eval
// (Reflect.apply(eval, null, ["..."]), eval.call(null,
// "..."), Function.call(null, "...")(), eval(s + ""),
// eval(`${s}`), Reflect['get']) are folded to the plain
// spellings the earlier passes already judge. Shadowed
// Object/Proxy/Reflect/eval/qualifier names, a non-empty
// Proxy handler, the wrong ternary branch and a wrong
// object key are left byte-identical, so they stay
// inert; reassignment is still judged downstream.

const review30Member = `[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*`
const review30Simple = `(?:null|undefined|true|false|[0-9]+(?:\.[0-9]+)?|\x01[0-9]+\x02|` + review30Member + `)`
const review30Qualifier = `((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?`

var (
	review30ArrayIndexRe = regexp.MustCompile(
		`\[\s*(` + review30Member + `)\s*\]\s*\[\s*0\s*\]`)
	review30ObjectPropRe = regexp.MustCompile(
		`\{([^{}]*)\}\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	review30IIFERe = regexp.MustCompile(
		`\(\s*\(\s*\)\s*=>\s*(?:\{\s*return\s+)?(` + review30Member + `)\s*;?\s*\}?\s*\)\s*\(\s*\)` +
			`|\(\s*function\s*\(\s*\)\s*\{\s*return\s+(` + review30Member + `)\s*;?\s*\}\s*\)\s*\(\s*\)`)
	review30TernaryRe = regexp.MustCompile(
		`\btrue\s*\?\s*(` + review30Member + `)\s*:\s*` + review30Simple +
			`|\bfalse\s*\?\s*` + review30Simple + `\s*:\s*(` + review30Member + `)`)
	review30ObjectWrapRe = regexp.MustCompile(
		review30Qualifier + `(Object)(?:\s*\.\s*(?:freeze|seal|preventExtensions))?\s*\(\s*(` + review30Member + `)\s*\)`)
	review30ProxyRe = regexp.MustCompile(
		`\bnew\s+` + review30Qualifier + `(Proxy)\s*\(\s*(` + review30Member + `)\s*,\s*\{\s*\}\s*\)`)
	review30LogicalDeclRe = regexp.MustCompile(
		`\b(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*(\|\||\?\?)\s*` + review30Simple + `\s*(;|,|\)|\}|$)`)
	review30AndDeclRe = regexp.MustCompile(
		`\b(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*&&\s*(` + review30Member + `)\s*(;|,|\)|\}|$)`)
	review30ArrayDefaultRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*\]\s*=\s*\[\s*(?:undefined\s*)?\]`)
	review30ObjectDefaultRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*\}\s*=\s*\{\s*\}`)
	review30LetAssignRe = regexp.MustCompile(
		`\b(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*;`)
	review30WindowPropRe = regexp.MustCompile(
		`\b(window|globalThis|self)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*;`)
	review30ImplicitRe = regexp.MustCompile(
		`(^|[;{}])\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*;`)
	review30ReflectBracketRe = regexp.MustCompile(
		`\bReflect\s*\[\s*(\x01[0-9]+\x02)\s*\]`)
	review30ReflectApplyEvalRe = regexp.MustCompile(
		review30Qualifier + `Reflect\s*\.\s*apply\s*\(\s*` + review30Qualifier +
			`(eval|Function|setTimeout|setInterval)\s*,\s*` + review30Simple +
			`\s*,\s*\[\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*` + review30Simple + `)*\s*\]\s*\)`)
	review30EvalCallApplyRe = regexp.MustCompile(
		review30Qualifier + `(eval|Function|setTimeout|setInterval)\s*\.\s*(call|apply)\s*\(\s*` +
			review30Simple + `\s*,\s*(\[)?\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*` +
			review30Simple + `)*\s*(\])?\s*\)`)
	review30EvalVarEmptyRe = regexp.MustCompile(
		`(` + review30Qualifier + `(?:eval|Function|setTimeout|setInterval))\s*\(\s*` +
			`(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*\+\s*(\x01[0-9]+\x02)|(\x01[0-9]+\x02)\s*\+\s*([A-Za-z_$][A-Za-z0-9_$]*)|` +
			`(\x01[0-9]+\x02)\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(\x01[0-9]+\x02))\s*([,)])`)
)

// review30Rewrite applies re at identifier boundaries
// only; repl returns the replacement or ok=false to
// leave the match byte-identical.
func review30Rewrite(code string, re *regexp.Regexp,
	repl func(sub []string, m []int) (string, bool)) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last {
			continue
		}
		// A match starting at a statement separator
		// (implicit-global assignment) needs no boundary.
		if !(code[m[0]] == ';' || code[m[0]] == '{' || code[m[0]] == '}') &&
			!review30BoundaryBefore(code, m[0]) {
			continue
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = code[m[2*i]:m[2*i+1]]
			}
		}
		text, ok := repl(sub, m)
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

// review30RewriteGated skips a rewrite whose marker
// substrings are absent, so huge bodies without the
// spelling never pay the regex scan.
func review30RewriteGated(code string, re *regexp.Regexp,
	repl func(sub []string, m []int) (string, bool), markers ...string) string {
	for _, marker := range markers {
		if strings.Contains(code, marker) {
			return review30Rewrite(code, re, repl)
		}
	}
	return code
}

// review30QualifierOK reports whether a possibly
// qualified platform name is the platform one: a bare
// name must be unshadowed, a qualified one needs an
// unshadowed global-object qualifier.
func review30QualifierOK(code, qualifier, name string) bool {
	if qualifier == "" {
		return !review30Shadowed(code, name)
	}
	root := review30RootRe.FindString(qualifier)
	return root != "" && !review30Shadowed(code, root)
}

// review30TruthyRoot reports whether expr is a platform
// root/member (always truthy and non-nullish) or a copy
// of one declared earlier in the snippet.
func review30TruthyRoot(code, expr string) bool {
	root := review30RootRe.FindString(strings.TrimSpace(expr))
	if root == "" || review30Shadowed(code, root) && review30PlatformRoots[root] {
		return false
	}
	if review30PlatformRoots[root] {
		return true
	}
	for _, m := range review30BindRe.FindAllStringSubmatch(code, -1) {
		if m[1] == root {
			rhsRoot := review30RootRe.FindString(strings.Trim(m[2], "() \t"))
			return review30PlatformRoots[rhsRoot] &&
				!review30Shadowed(code, rhsRoot)
		}
	}
	return false
}

func review30LiteralEmpty(literals []string, placeholder string) bool {
	loc := review30PlaceholderRe.FindStringSubmatch(placeholder)
	if loc == nil {
		return false
	}
	n, err := strconv.Atoi(loc[1])
	if err != nil {
		return false
	}
	v, ok := review30LiteralAt(literals, n)
	return ok && v == ""
}

// Lane E (2026-12-31): tagged-template string-eval
// (eval`…` calls eval with the template strings, which
// coerce to the literal code) and container aliases
// (const a=[root]; a[0], Object.assign(o,{k:root}); o.k)
// fold to the plain spellings. Shadowed callees/Object,
// a mutated container and a duplicate key whose last
// value is a fake stay inert.
var (
	laneETaggedRe = regexp.MustCompile(
		review30Qualifier + `(eval|Function|setTimeout|setInterval)\s*(\x01[0-9]+\x02)`)
	laneEArrayDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[([^\[\]]*)\]\s*;`)
	laneEObjectAssignVarRe = regexp.MustCompile(
		review30Qualifier + `(Object)\s*\.\s*assign\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\)`)
	laneEObjectAssignInlineRe = regexp.MustCompile(
		review30Qualifier + `(Object)\s*\.\s*assign\s*\(\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*,\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	laneEMemberFullRe  = regexp.MustCompile(`^` + review30Member + `$`)
	laneESimpleFullRe  = regexp.MustCompile(`^` + review30Simple + `$`)
	laneEParenMemberRe = regexp.MustCompile(
		`\(\s*(` + review30Member + `)\s*\)\s*\.\s*(get|store)\b`)
)

func laneEParsePairs(pairs string, literals []string) (map[string]string, bool) {
	out := map[string]string{}
	for _, pair := range strings.Split(pairs, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		key, expr, hasColon := strings.Cut(pair, ":")
		key = strings.TrimSpace(key)
		expr = strings.TrimSpace(expr)
		if !hasColon {
			expr = key
		}
		if loc := review30PlaceholderRe.FindStringSubmatchIndex(key); loc != nil &&
			loc[0] == 0 && loc[1] == len(key) {
			v, ok := review30LiteralText(literals, key)
			if !ok {
				return nil, false
			}
			key = v
		}
		if !review30IdentRe.MatchString(key) {
			return nil, false
		}
		if !laneEMemberFullRe.MatchString(expr) &&
			!laneESimpleFullRe.MatchString(expr) {
			// An opaque fake (class/function/object
			// literal) overwrites an earlier real
			// value; it is not the platform object.
			expr = "0"
		}
		out[key] = expr // duplicate key: last wins
	}
	return out, true
}

// laneEHasMemberElem reports whether an array
// holds a member expression that could name a
// platform object; opaque/simple-only arrays cannot
// create a guard shape and are skipped, bounding
// work on huge generated bodies (2026-12-31 lane E).
func laneEHasMemberElem(elems []string) bool {
	for _, elem := range elems {
		if laneEMemberFullRe.MatchString(elem) {
			return true
		}
	}
	return false
}

// laneEMutated reports whether name (or a member/index
// of it) is assigned or mutated by a mutating array
// method at or after from.
func laneEMutated(code, name string, from int) bool {
	if from > len(code) {
		return true
	}
	segment := code[from:]
	assignRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
		`\s*(?:\[[^\]]*\]|\.\s*[A-Za-z_$][A-Za-z0-9_$]*)?\s*(\+\+|--|\+=|-=|\*=|/=|=)`)
	for _, m := range assignRe.FindAllStringSubmatchIndex(segment, -1) {
		op := segment[m[2]:m[3]]
		if op != "=" {
			return true
		}
		next := m[3]
		if next < len(segment) && (segment[next] == '=' || segment[next] == '>') {
			continue // comparison or arrow, not assignment
		}
		return true
	}
	mutateRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
		`\s*\.\s*(?:push|pop|shift|unshift|splice|sort|reverse|fill|copyWithin|set|delete|clear)\s*\(`)
	return mutateRe.MatchString(segment)
}

func laneEReplaceUses(code string, from int, useRe *regexp.Regexp,
	repl func(sub []string) (string, bool)) string {
	head, tail := code[:from], code[from:]
	matches := useRe.FindAllStringSubmatchIndex(tail, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] > 0 {
			c := tail[m[0]-1]
			if c == '.' || c == '_' || c == '$' ||
				c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' || c >= 0x80 {
				continue
			}
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = tail[m[2*i]:m[2*i+1]]
			}
		}
		text, ok := repl(sub)
		if !ok {
			continue
		}
		out.WriteString(tail[last:m[0]])
		out.WriteString(text)
		last = m[1]
	}
	out.WriteString(tail[last:])
	return head + out.String()
}

// Lane E wave 2 (2026-12-31): Reflect.set /
// Object.defineProperty container writes, Map literal
// reads, spread/Array.from declarations, for-of over a
// one-element array, and inline .at/.pop/.shift reads
// fold like the wave-1 container aliases. Shadowed
// Reflect/Object/Map/Array and mutated containers stay
// inert.
var (
	laneEReflectSetRe = regexp.MustCompile(
		review30Qualifier + `(Reflect)\s*\.\s*set\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*,\s*(` + review30Member + `)\s*\)`)
	laneEDefinePropertyRe = regexp.MustCompile(
		review30Qualifier + `(Object)\s*\.\s*defineProperty\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*(\x01[0-9]+\x02)\s*,\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\)`)
	laneESpreadObjectDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\{\s*\.\.\.\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\}\s*;`)
	laneESpreadArrayDeclRe = regexp.MustCompile(
		`(\b(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*)\[\s*\.\.\.\s*\[([^\[\]]*)\]\s*\](\s*;)`)
	laneEArrayFromDeclRe = regexp.MustCompile(
		`(\b(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*)Array\s*\.\s*from\s*\(\s*\[([^\[\]]*)\]\s*\)(\s*;)`)
	laneEForOfRe = regexp.MustCompile(
		`\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\s*\[\s*(` + review30Member + `)\s*\]\s*\)`)
	laneEInlineAtRe = regexp.MustCompile(
		`\[([^\[\]]*)\]\s*\.\s*at\s*\(\s*(-?[0-9]+)\s*\)`)
	laneEInlinePopRe = regexp.MustCompile(
		`\[\s*(` + review30Member + `)\s*\]\s*\.\s*(?:pop|shift)\s*\(\s*\)`)
	laneEMapDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+Map\s*\(\s*\[((?:\s*\[\s*\x01[0-9]+\x02\s*,\s*(?:` + review30Member + `|class\s*\{\s*\}|\{(?:[^{}]|\{[^{}]*\})*\})\s*\]\s*,?)+)\]\s*\)\s*;`)
	laneEMapEntryRe = regexp.MustCompile(
		`\[\s*(\x01[0-9]+\x02)\s*,\s*(` + review30Member + `|class\s*\{\s*\}|\{(?:[^{}]|\{[^{}]*\})*\})\s*\]`)
)

func laneEParseElems(text string) ([]string, bool) {
	var elems []string
	for _, elem := range strings.Split(text, ",") {
		elem = strings.TrimSpace(elem)
		if elem != "" && !laneEMemberFullRe.MatchString(elem) &&
			!laneESimpleFullRe.MatchString(elem) {
			elem = "0" // opaque fake element
		}
		elems = append(elems, elem)
	}
	return elems, true
}

// Lane E wave 3 (2026-12-31): object-literal
// declarations (incl. Object.freeze), multi-source
// Object.assign, Reflect.get on a known container,
// for-of over several elements / Object.values /
// Object.entries, and try{throw …}catch(name) fold
// like the earlier container aliases.
var (
	laneEObjectDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*;`)
	laneEObjectFreezeDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` +
			review30Qualifier + `(Object)\s*\.\s*(?:freeze|seal|preventExtensions)\s*\(\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\)\s*;`)
	laneEObjectAssignMultiRe = regexp.MustCompile(
		review30Qualifier + `(Object)\s*\.\s*assign\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*((?:\s*,\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})+)\s*\)`)
	laneEObjectAssignInlineMultiRe = regexp.MustCompile(
		review30Qualifier + `(Object)\s*\.\s*assign\s*\(\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}\s*((?:\s*,\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})+)\s*\)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	laneEForOfMultiRe = regexp.MustCompile(
		`\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\s*\[([^\]]*)\]\s*\)`)
	laneEForOfValuesRe = regexp.MustCompile(
		`\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\s*` +
			review30Qualifier + `(Object)\s*\.\s*values\s*\(\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\)\s*\)`)
	laneEForOfEntriesRe = regexp.MustCompile(
		`\bfor\s*\(\s*(?:const|let|var)\s*\[\s*[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s+of\s*` +
			review30Qualifier + `(Object)\s*\.\s*entries\s*\(\s*\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}\s*\)\s*\)`)
	laneECatchThrowRe = regexp.MustCompile(
		`\btry\s*\{\s*throw\s+(` + review30Member + `)\s*;?\s*\}\s*catch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{`)
	laneEReflectGetContainerRe = regexp.MustCompile(
		review30Qualifier + `(Reflect)\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*(\x01[0-9]+\x02)\s*\)`)
	laneEBraceObjectRe = regexp.MustCompile(`\{((?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)\}`)
)

// laneESplitTopLevel splits on commas outside any
// bracket nesting (lexed code: literals are
// placeholders, so their commas cannot split).
func laneESplitTopLevel(text string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, text[start:i])
				start = i + 1
			}
		}
	}
	return append(out, text[start:])
}

// laneESingleMember picks the one member expression
// among candidates (the loop body runs with it once);
// several distinct members stay unjudged here.
func laneESingleMember(candidates []string) (string, bool) {
	found := ""
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if !laneEMemberFullRe.MatchString(candidate) {
			continue
		}
		if found != "" && found != candidate {
			return "", false
		}
		found = candidate
	}
	return found, found != ""
}

// Lane E wave 4 (2026-12-31): Set literal reads,
// Promise.resolve().then(name => …), await of a
// resolved/member value, and Object.fromEntries fold
// like the earlier container aliases. An opaque fake
// value (class/function/object literal) in a container
// overwrites an earlier real value instead of voiding
// the whole container judgement.
var (
	laneESetDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+Set\s*\(\s*\[([^\]]*)\]\s*\)\s*;`)
	laneEPromiseThenRe = regexp.MustCompile(
		review30Qualifier + `(Promise)\s*\.\s*resolve\s*\(\s*(` + review30Member + `)\s*\)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:function\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{|\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*=>)`)
	laneEAwaitDeclRe = regexp.MustCompile(
		`(\b(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*)await\s+(?:` +
			review30Qualifier + `(Promise)\s*\.\s*resolve\s*\(\s*(` + review30Member + `)\s*\)|(` + review30Member + `))`)
	laneEFromEntriesDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` +
			review30Qualifier + `(Object)\s*\.\s*fromEntries\s*\(\s*\[((?:\s*\[\s*\x01[0-9]+\x02\s*,\s*(?:` + review30Member + `|class\s*\{\s*\}|\{(?:[^{}]|\{[^{}]*\})*\})\s*\]\s*,?)+)\]\s*\)\s*;`)
)

var laneEWeakRefDeclRe = regexp.MustCompile(
	`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+WeakRef\s*\(\s*(` + review30Member + `)\s*\)\s*;`)

var laneEGeneratorDeclRe = regexp.MustCompile(
	`\bfunction\s*\*\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)\s*\{\s*yield\s+(` + review30Member + `)\s*;?\s*\}`)

// laneEQualifierOK caches review30QualifierOK per
// snippet: the shadow scan is a complex regex over the
// whole code, and container handling asks it once per
// write on brace-heavy bodies (2026-12-31 lane E).
var (
	laneEQualifierMu    sync.Mutex
	laneEQualifierCache = map[string]bool{}
)

func laneEQualifierOK(code, qualifier, name string) bool {
	key := qualifier + "\x00" + name + "\x00" + code
	laneEQualifierMu.Lock()
	if v, ok := laneEQualifierCache[key]; ok {
		laneEQualifierMu.Unlock()
		return v
	}
	laneEQualifierMu.Unlock()
	v := review30QualifierOK(code, qualifier, name)
	laneEQualifierMu.Lock()
	if len(laneEQualifierCache) >= 64 {
		laneEQualifierCache = map[string]bool{}
	}
	laneEQualifierCache[key] = v
	laneEQualifierMu.Unlock()
	return v
}

func laneEContainerNormalize4(code string, literals []string) string {
	// Generator yield reads (2026-12-31 lane E wave 6).
	if strings.Contains(code, "yield") {
		matches := laneEGeneratorDeclRe.FindAllStringSubmatchIndex(code, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			name := code[m[2]:m[3]]
			expr := strings.TrimSpace(code[m[4]:m[5]])
			nextRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\(\s*\)\s*\.\s*next\s*\(\s*\)\s*\.\s*value\b`)
			code = laneEReplaceUses(code, m[1], nextRe,
				func(use []string) (string, bool) {
					return "(" + expr + ")", true
				})
		}
	}
	// WeakRef deref reads (2026-12-31 lane E wave 5).
	if strings.Contains(code, "WeakRef") && !review30Shadowed(code, "WeakRef") {
		matches := laneEWeakRefDeclRe.FindAllStringSubmatchIndex(code, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			name := code[m[2]:m[3]]
			if laneEMutated(code, name, m[1]) {
				continue
			}
			expr := strings.TrimSpace(code[m[4]:m[5]])
			derefRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\.\s*deref\s*\(\s*\)`)
			code = laneEReplaceUses(code, m[1], derefRe,
				func(use []string) (string, bool) {
					return "(" + expr + ")", true
				})
		}
	}
	code = review30RewriteGated(code, laneEPromiseThenRe,
		func(sub []string, m []int) (string, bool) {
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			name := sub[4]
			if name == "" {
				name = sub[5]
			}
			return "const " + name + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "Promise")
	code = review30RewriteGated(code, laneEAwaitDeclRe,
		func(sub []string, m []int) (string, bool) {
			expr := sub[5]
			if sub[3] != "" {
				if !laneEQualifierOK(code, sub[2], sub[3]) {
					return "", false
				}
				expr = sub[4]
			}
			return sub[1] + strings.TrimSpace(expr), true
		}, "await")
	// Set literal reads: [...s][idx], for (const x of s).
	if strings.Contains(code, "Set") && !review30Shadowed(code, "Set") {
		matches := laneESetDeclRe.FindAllStringSubmatchIndex(code, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			name := code[m[2]:m[3]]
			if laneEMutated(code, name, m[1]) {
				continue
			}
			elems, ok := laneEParseElems(code[m[4]:m[5]])
			if !ok || !laneEHasMemberElem(elems) {
				continue
			}
			spreadRe := regexp.MustCompile(`\[\s*\.\.\.\s*` +
				regexp.QuoteMeta(name) + `\s*\]\s*\[\s*([0-9]+)\s*\]`)
			code = laneEReplaceUses(code, m[1], spreadRe,
				func(use []string) (string, bool) {
					idx, err := strconv.Atoi(use[1])
					if err != nil || idx >= len(elems) || elems[idx] == "" {
						return "", false
					}
					return "(" + elems[idx] + ")", true
				})
			forOfRe := regexp.MustCompile(`\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\s+` +
				regexp.QuoteMeta(name) + `\s*\)`)
			valuesRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\.\s*values\s*\(\s*\)\s*\.\s*next\s*\(\s*\)\s*\.\s*value\b`)
			code = laneEReplaceUses(code, m[1], valuesRe,
				func(use []string) (string, bool) {
					if len(elems) == 0 || elems[0] == "" {
						return "", false
					}
					return "(" + elems[0] + ")", true
				})
			code = laneEReplaceUses(code, m[1], forOfRe,
				func(use []string) (string, bool) {
					elem, ok := laneESingleMember(elems)
					if !ok {
						return "", false
					}
					return "const " + use[1] + "=" + elem + ";", true
				})
		}
	}
	// Object.fromEntries([[key, expr], …]) declarations.
	if strings.Contains(code, "fromEntries") {
		matches := laneEFromEntriesDeclRe.FindAllStringSubmatchIndex(code, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			sub := make([]string, len(m)/2)
			for j := range sub {
				if m[2*j] >= 0 {
					sub[j] = code[m[2*j]:m[2*j+1]]
				}
			}
			if !laneEQualifierOK(code, sub[2], sub[3]) ||
				laneEMutated(code, sub[1], m[1]) {
				continue
			}
			props := map[string]string{}
			ok := true
			for _, e := range laneEMapEntryRe.FindAllStringSubmatch(sub[4], -1) {
				key, good := review30LiteralText(literals, e[1])
				if !good || !review30IdentRe.MatchString(key) {
					ok = false
					break
				}
				props[key] = strings.TrimSpace(e[2])
			}
			if !ok {
				continue
			}
			useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(sub[1]) +
				`\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
			code = laneEReplaceUses(code, m[1], useRe,
				func(use []string) (string, bool) {
					expr, ok := props[use[1]]
					if !ok {
						return "", false
					}
					return "(" + expr + ")", true
				})
		}
	}
	return code
}

func laneEContainerNormalize3(code string, literals []string) string {
	code = laneEContainerNormalize4(code, literals)
	code = review30RewriteGated(code, laneECatchThrowRe,
		func(sub []string, m []int) (string, bool) {
			return "const " + sub[2] + "=" + strings.TrimSpace(sub[1]) + ";{", true
		}, "catch")
	code = review30RewriteGated(code, laneEForOfMultiRe,
		func(sub []string, m []int) (string, bool) {
			elem, ok := laneESingleMember(laneESplitTopLevel(sub[2]))
			if !ok {
				return "", false
			}
			return "const " + sub[1] + "=" + elem + ";", true
		}, "for")
	for _, re := range []*regexp.Regexp{laneEForOfValuesRe, laneEForOfEntriesRe} {
		code = review30RewriteGated(code, re,
			func(sub []string, m []int) (string, bool) {
				if !laneEQualifierOK(code, sub[2], sub[3]) {
					return "", false
				}
				props, ok := laneEParsePairs(sub[4], literals)
				if !ok {
					return "", false
				}
				var values []string
				for _, v := range props {
					values = append(values, v)
				}
				elem, ok := laneESingleMember(values)
				if !ok {
					return "", false
				}
				return "const " + sub[1] + "=" + elem + ";", true
			}, "Object")
	}
	// Multi-source inline Object.assign.
	code = review30RewriteGated(code, laneEObjectAssignInlineMultiRe,
		func(sub []string, m []int) (string, bool) {
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			merged := map[string]string{}
			for _, obj := range laneEBraceObjectRe.FindAllStringSubmatch(sub[3], -1) {
				parsed, ok := laneEParsePairs(obj[1], literals)
				if !ok {
					return "", false
				}
				for k, v := range parsed {
					merged[k] = v
				}
			}
			expr, ok := merged[sub[4]]
			if !ok {
				return "", false
			}
			return "(" + expr + ")", true
		}, "Object")
	// Object declarations and multi-source assign
	// writes, then o.prop / Reflect.get(o, "prop") reads.
	type write struct {
		end   int
		name  string
		props map[string]string
	}
	var writes []write
	if strings.Contains(code, "{") {
		for _, m := range laneEObjectDeclRe.FindAllStringSubmatchIndex(code, -1) {
			props, ok := laneEParsePairs(code[m[4]:m[5]], literals)
			if !ok || len(props) == 0 {
				continue
			}
			writes = append(writes, write{m[1], code[m[2]:m[3]], props})
		}
		for _, m := range laneEObjectFreezeDeclRe.FindAllStringSubmatchIndex(code, -1) {
			sub := make([]string, len(m)/2)
			for j := range sub {
				if m[2*j] >= 0 {
					sub[j] = code[m[2*j]:m[2*j+1]]
				}
			}
			if !laneEQualifierOK(code, sub[2], sub[3]) {
				continue
			}
			props, ok := laneEParsePairs(sub[4], literals)
			if !ok {
				continue
			}
			writes = append(writes, write{m[1], sub[1], props})
		}
		for _, m := range laneEObjectAssignMultiRe.FindAllStringSubmatchIndex(code, -1) {
			sub := make([]string, len(m)/2)
			for j := range sub {
				if m[2*j] >= 0 {
					sub[j] = code[m[2*j]:m[2*j+1]]
				}
			}
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				continue
			}
			merged := map[string]string{}
			ok := true
			for _, obj := range laneEBraceObjectRe.FindAllStringSubmatch(sub[4], -1) {
				parsed, good := laneEParsePairs(obj[1], literals)
				if !good {
					ok = false
					break
				}
				for k, v := range parsed {
					merged[k] = v
				}
			}
			if !ok {
				continue
			}
			writes = append(writes, write{m[1], sub[3], merged})
		}
	}
	if len(writes) > 256 {
		writes = writes[:256]
	}
	for i := len(writes) - 1; i >= 0; i-- {
		w := writes[i]
		if laneEMutated(code, w.name, w.end) {
			continue
		}
		if strings.Contains(code, "Reflect") {
			code = laneEReplaceUses(code, w.end, laneEReflectGetContainerRe,
				func(use []string) (string, bool) {
					if use[3] != w.name ||
						!laneEQualifierOK(code, use[1], use[2]) {
						return "", false
					}
					key, ok := review30LiteralText(literals, use[4])
					if !ok {
						return "", false
					}
					expr, ok := w.props[key]
					if !ok {
						return "", false
					}
					return "(" + expr + ")", true
				})
		}
		useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(w.name) +
			`\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
		code = laneEReplaceUses(code, w.end, useRe,
			func(use []string) (string, bool) {
				expr, ok := w.props[use[1]]
				if !ok {
					return "", false
				}
				return "(" + expr + ")", true
			})
	}
	return code
}

func laneEContainerNormalize2(code string, literals []string) string {
	code = laneEContainerNormalize3(code, literals)
	// Declaration spellings that are plain containers.
	code = review30RewriteGated(code, laneESpreadArrayDeclRe,
		func(sub []string, m []int) (string, bool) {
			if _, ok := laneEParseElems(sub[2]); !ok {
				return "", false
			}
			return sub[1] + "[" + sub[2] + "]" + sub[3], true
		}, "...")
	code = review30RewriteGated(code, laneEArrayFromDeclRe,
		func(sub []string, m []int) (string, bool) {
			if review30Shadowed(code, "Array") {
				return "", false
			}
			if _, ok := laneEParseElems(sub[2]); !ok {
				return "", false
			}
			return sub[1] + "[" + sub[2] + "]" + sub[3], true
		}, "Array")
	code = review30RewriteGated(code, laneEForOfRe,
		func(sub []string, m []int) (string, bool) {
			return "const " + sub[1] + "=" + strings.TrimSpace(sub[2]) + ";", true
		}, "for")
	code = review30RewriteGated(code, laneEInlineAtRe,
		func(sub []string, m []int) (string, bool) {
			elems, ok := laneEParseElems(sub[1])
			if !ok {
				return "", false
			}
			idx, err := strconv.Atoi(sub[2])
			if err != nil {
				return "", false
			}
			if idx < 0 {
				idx += len(elems)
			}
			if idx < 0 || idx >= len(elems) || elems[idx] == "" {
				return "", false
			}
			return "(" + elems[idx] + ")", true
		}, ".at")
	code = review30RewriteGated(code, laneEInlinePopRe,
		func(sub []string, m []int) (string, bool) {
			return "(" + strings.TrimSpace(sub[1]) + ")", true
		}, "pop", "shift")
	// Container writes: Reflect.set / defineProperty /
	// spread-object declaration, then o.prop reads.
	type write struct {
		at, end int
		name    string
		props   map[string]string
	}
	var writes []write
	if strings.Contains(code, "Reflect") {
		for _, m := range laneEReflectSetRe.FindAllStringSubmatchIndex(code, -1) {
			sub := make([]string, len(m)/2)
			for j := range sub {
				if m[2*j] >= 0 {
					sub[j] = code[m[2*j]:m[2*j+1]]
				}
			}
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				continue
			}
			key, ok := review30LiteralText(literals, sub[4])
			if !ok || !review30IdentRe.MatchString(key) {
				continue
			}
			writes = append(writes, write{m[0], m[1], sub[3],
				map[string]string{key: strings.TrimSpace(sub[5])}})
		}
	}
	if strings.Contains(code, "defineProperty") {
		for _, m := range laneEDefinePropertyRe.FindAllStringSubmatchIndex(code, -1) {
			sub := make([]string, len(m)/2)
			for j := range sub {
				if m[2*j] >= 0 {
					sub[j] = code[m[2*j]:m[2*j+1]]
				}
			}
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				continue
			}
			key, ok := review30LiteralText(literals, sub[4])
			if !ok || !review30IdentRe.MatchString(key) {
				continue
			}
			descriptor, ok := laneEParsePairs(sub[5], literals)
			if !ok {
				continue
			}
			value, ok := descriptor["value"]
			if !ok {
				continue
			}
			writes = append(writes, write{m[0], m[1], sub[3],
				map[string]string{key: value}})
		}
	}
	if strings.Contains(code, "...") {
		for _, m := range laneESpreadObjectDeclRe.FindAllStringSubmatchIndex(code, -1) {
			props, ok := laneEParsePairs(code[m[4]:m[5]], literals)
			if !ok {
				continue
			}
			writes = append(writes, write{m[0], m[1], code[m[2]:m[3]], props})
		}
	}
	if len(writes) > 256 {
		writes = writes[:256]
	}
	for i := len(writes) - 1; i >= 0; i-- {
		w := writes[i]
		if laneEMutated(code, w.name, w.end) {
			continue
		}
		useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(w.name) +
			`\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
		code = laneEReplaceUses(code, w.end, useRe,
			func(use []string) (string, bool) {
				expr, ok := w.props[use[1]]
				if !ok {
					return "", false
				}
				return "(" + expr + ")", true
			})
	}
	// Map literal reads.
	if strings.Contains(code, "Map") && !review30Shadowed(code, "Map") {
		matches := laneEMapDeclRe.FindAllStringSubmatchIndex(code, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			name := code[m[2]:m[3]]
			if laneEMutated(code, name, m[1]) {
				continue
			}
			entries := map[string]string{}
			ok := true
			for _, e := range laneEMapEntryRe.FindAllStringSubmatch(code[m[4]:m[5]], -1) {
				key, good := review30LiteralText(literals, e[1])
				if !good {
					ok = false
					break
				}
				entries[key] = strings.TrimSpace(e[2])
			}
			if !ok {
				continue
			}
			useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\.\s*get\s*\(\s*(\x01[0-9]+\x02)\s*\)`)
			code = laneEReplaceUses(code, m[1], useRe,
				func(use []string) (string, bool) {
					key, good := review30LiteralText(literals, use[1])
					if !good {
						return "", false
					}
					expr, good := entries[key]
					if !good {
						return "", false
					}
					return "(" + expr + ")", true
				})
		}
	}
	return code
}

func laneEContainerNormalize(code string, literals []string) string {
	code = laneEContainerNormalize2(code, literals)
	// Tagged-template string-eval first.
	code = review30RewriteGated(code, laneETaggedRe,
		func(sub []string, m []int) (string, bool) {
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			if m[1] < len(code) {
				c := code[m[1]]
				if c == 0x01 || c == '_' || c == '$' ||
					c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
					c >= 'A' && c <= 'Z' {
					return "", false // interpolated template
				}
			}
			return sub[1] + sub[2] + "(" + sub[3] + ")", true
		}, "eval", "Function", "setTimeout", "setInterval")
	// Inline Object.assign({…},{…}).prop.
	code = review30RewriteGated(code, laneEObjectAssignInlineRe,
		func(sub []string, m []int) (string, bool) {
			if !laneEQualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			merged := map[string]string{}
			for _, pairs := range []string{sub[3], sub[4]} {
				parsed, ok := laneEParsePairs(pairs, literals)
				if !ok {
					return "", false
				}
				for k, v := range parsed {
					merged[k] = v
				}
			}
			expr, ok := merged[sub[5]]
			if !ok {
				return "", false
			}
			return "(" + expr + ")", true
		}, "Object")
	// Object.assign(o, {…}); o.prop — single assign only.
	if strings.Contains(code, "Object") {
		matches := laneEObjectAssignVarRe.FindAllStringSubmatchIndex(code, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			sub := make([]string, len(m)/2)
			for j := range sub {
				if m[2*j] >= 0 {
					sub[j] = code[m[2*j]:m[2*j+1]]
				}
			}
			name := sub[3]
			if !laneEQualifierOK(code, sub[1], sub[2]) ||
				laneEMutated(code, name, m[1]) {
				continue
			}
			// A second assign to the same target could
			// overwrite the prop: stay inert.
			assigns := 0
			for _, other := range matches {
				if code[other[6]:other[7]] == name {
					assigns++
				}
			}
			if assigns != 1 {
				continue
			}
			props, ok := laneEParsePairs(sub[4], literals)
			if !ok {
				continue
			}
			useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
			code = laneEReplaceUses(code, m[1], useRe,
				func(use []string) (string, bool) {
					expr, ok := props[use[1]]
					if !ok {
						return "", false
					}
					return "(" + expr + ")", true
				})
		}
	}
	// const a = [elem, …]; a[idx].
	if strings.Contains(code, "[") {
		matches := laneEArrayDeclRe.FindAllStringSubmatchIndex(code, -1)
		if len(matches) > 256 {
			matches = matches[:256]
		}
		for i := len(matches) - 1; i >= 0; i-- {
			m := matches[i]
			name := code[m[2]:m[3]]
			if laneEMutated(code, name, m[1]) {
				continue
			}
			elems, ok := laneEParseElems(code[m[4]:m[5]])
			if !ok {
				continue
			}
			useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\[\s*([0-9]+)\s*\]`)
			code = laneEReplaceUses(code, m[1], useRe,
				func(use []string) (string, bool) {
					idx, err := strconv.Atoi(use[1])
					if err != nil || idx >= len(elems) || elems[idx] == "" {
						return "", false
					}
					return "(" + elems[idx] + ")", true
				})
			atRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\.\s*at\s*\(\s*(-?[0-9]+)\s*\)`)
			code = laneEReplaceUses(code, m[1], atRe,
				func(use []string) (string, bool) {
					idx, err := strconv.Atoi(use[1])
					if err != nil {
						return "", false
					}
					if idx < 0 {
						idx += len(elems)
					}
					if idx < 0 || idx >= len(elems) || elems[idx] == "" {
						return "", false
					}
					return "(" + elems[idx] + ")", true
				})
		}
	}
	// (navigator.credentials).get(…) is the plain call.
	code = review30RewriteGated(code, laneEParenMemberRe,
		func(sub []string, m []int) (string, bool) {
			return strings.TrimSpace(sub[1]) + "." + sub[2], true
		}, ")")
	return code
}

func review30Normalize(code string, literals []string) string {
	code = laneEContainerNormalize(code, literals)
	// Indirect string-eval first: the folded direct call
	// is then expanded by the string-eval pass.
	code = review30RewriteGated(code, review30ReflectBracketRe,
		func(sub []string, m []int) (string, bool) {
			if review30Shadowed(code, "Reflect") {
				return "", false
			}
			name, ok := review30LiteralText(literals, sub[1])
			if !ok || !review30IdentRe.MatchString(name) {
				return "", false
			}
			return "Reflect." + name, true
		}, "Reflect")
	code = review30RewriteGated(code, review30ReflectApplyEvalRe,
		func(sub []string, m []int) (string, bool) {
			// sub: 1=Reflect qualifier, 2=callee qualifier,
			// 3=callee, 4=literal body.
			if !review30QualifierOK(code, sub[1], "Reflect") ||
				!review30QualifierOK(code, sub[2], sub[3]) {
				return "", false
			}
			return sub[3] + "(" + sub[4] + ")", true
		}, "Reflect")
	code = review30RewriteGated(code, review30EvalCallApplyRe,
		func(sub []string, m []int) (string, bool) {
			// sub: 1=qualifier, 2=callee, 3=call/apply,
			// 4='[' (apply), 5=literal body, 6=']'.
			if !review30QualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			if sub[3] == "apply" && (sub[4] == "" || sub[6] == "") {
				return "", false
			}
			if sub[3] == "call" && sub[4] != "" {
				return "", false
			}
			return sub[2] + "(" + sub[5] + ")", true
		}, "call", "apply")
	code = review30RewriteGated(code, review30EvalVarEmptyRe,
		func(sub []string, m []int) (string, bool) {
			// sub: 1=callee (with 2=its qualifier), then
			// s+"", ""+s or the lexed `${s}` triple, last
			// group is the closing , or ).
			callee := sub[1]
			name := review30RootRe.FindString(
				strings.TrimPrefix(callee, sub[2]))
			if !review30QualifierOK(code, sub[2], name) {
				return "", false
			}
			varVar := ""
			switch {
			case sub[3] != "" && review30LiteralEmpty(literals, sub[4]):
				varVar = sub[3]
			case sub[6] != "" && review30LiteralEmpty(literals, sub[5]):
				varVar = sub[6]
			case sub[8] != "" && review30LiteralEmpty(literals, sub[7]) &&
				review30LiteralEmpty(literals, sub[9]):
				varVar = sub[8]
			default:
				return "", false
			}
			return callee + "(" + varVar + sub[10], true
		}, "eval", "Function", "setTimeout", "setInterval")
	// Container/identity wrappers.
	code = review30RewriteGated(code, review30ArrayIndexRe,
		func(sub []string, m []int) (string, bool) {
			return "(" + strings.TrimSpace(sub[1]) + ")", true
		}, "]")
	code = review30RewriteGated(code, review30ObjectPropRe,
		func(sub []string, m []int) (string, bool) {
			// Parse simple key:expr pairs; a duplicate key
			// keeps its last value, exactly as the browser
			// object does. Any unparseable pair (spread,
			// method, nested value) leaves it inert.
			found := ""
			for _, pair := range strings.Split(sub[1], ",") {
				pair = strings.TrimSpace(pair)
				if pair == "" {
					continue
				}
				key, expr, hasColon := strings.Cut(pair, ":")
				key = strings.TrimSpace(key)
				expr = strings.TrimSpace(expr)
				if !hasColon {
					expr = key // shorthand {navigator}
				}
				if loc := review30PlaceholderRe.FindStringSubmatchIndex(key); loc != nil &&
					loc[0] == 0 && loc[1] == len(key) {
					v, ok := review30LiteralText(literals, key)
					if !ok {
						return "", false
					}
					key = v
				}
				if !review30IdentRe.MatchString(key) ||
					!regexp.MustCompile(`^`+review30Member+`$`).MatchString(expr) &&
						!regexp.MustCompile(`^`+review30Simple+`$`).MatchString(expr) {
					return "", false
				}
				if key == sub[2] {
					found = expr
				}
			}
			if found == "" {
				return "", false
			}
			return "(" + found + ")", true
		}, "}")
	code = review30RewriteGated(code, review30IIFERe,
		func(sub []string, m []int) (string, bool) {
			expr := sub[1]
			if expr == "" {
				expr = sub[2]
			}
			return "(" + strings.TrimSpace(expr) + ")", true
		}, "=>", "function")
	code = review30RewriteGated(code, review30TernaryRe,
		func(sub []string, m []int) (string, bool) {
			expr := sub[1]
			if expr == "" {
				expr = sub[2]
			}
			return "(" + strings.TrimSpace(expr) + ")", true
		}, "?")
	code = review30RewriteGated(code, review30ObjectWrapRe,
		func(sub []string, m []int) (string, bool) {
			if !review30QualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			return "(" + strings.TrimSpace(sub[3]) + ")", true
		}, "Object")
	code = review30RewriteGated(code, review30ProxyRe,
		func(sub []string, m []int) (string, bool) {
			if !review30QualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			return "(" + strings.TrimSpace(sub[3]) + ")", true
		}, "Proxy")
	// Logical/default aliases of a platform root.
	code = review30RewriteGated(code, review30LogicalDeclRe,
		func(sub []string, m []int) (string, bool) {
			if !review30TruthyRoot(code, sub[3]) {
				return "", false
			}
			return sub[1] + " " + sub[2] + "=" +
				strings.TrimSpace(sub[3]) + sub[5], true
		}, "||", "??")
	code = review30RewriteGated(code, review30AndDeclRe,
		func(sub []string, m []int) (string, bool) {
			if !review30TruthyRoot(code, sub[3]) {
				return "", false
			}
			return sub[1] + " " + sub[2] + "=" +
				strings.TrimSpace(sub[4]) + sub[5], true
		}, "&&")
	for _, re := range []*regexp.Regexp{review30ArrayDefaultRe, review30ObjectDefaultRe} {
		code = review30Rewrite(code, re,
			func(sub []string, m []int) (string, bool) {
				if review30PlatformRoots[sub[1]] {
					return "", false
				}
				return "const " + sub[1] + "=" + strings.TrimSpace(sub[2]), true
			})
	}
	// Assignment-form aliases become plain declarations
	// the alias-chain rule already judges (reassignment
	// included).
	code = review30RewriteGated(code, review30LetAssignRe,
		func(sub []string, m []int) (string, bool) {
			if sub[1] != sub[2] || review30PlatformRoots[sub[1]] {
				return "", false
			}
			return "const " + sub[1] + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "let", "var")
	code = review30RewriteGated(code, review30WindowPropRe,
		func(sub []string, m []int) (string, bool) {
			if review30PlatformRoots[sub[2]] ||
				review30Shadowed(code, sub[1]) ||
				review30Shadowed(code, sub[2]) {
				return "", false
			}
			return "const " + sub[2] + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "window", "globalThis", "self")
	code = review30RewriteGated(code, review30ImplicitRe,
		func(sub []string, m []int) (string, bool) {
			if review30PlatformRoots[sub[2]] ||
				review30Shadowed(code, sub[2]) {
				return "", false
			}
			return sub[1] + "const " + sub[2] + "=" +
				strings.TrimSpace(sub[3]) + ";", true
		}, "=")
	return code
}

// Local equivalents of the second-pass helpers this
// guard does not carry.
var (
	review30PlaceholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	review30IdentRe       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	review30RootRe        = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
	review30BindRe        = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\(?\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*\)*)`)
	review30ShadowMu    sync.Mutex
	review30ShadowCache = map[string]*regexp.Regexp{}
)

var review30PlatformRoots = map[string]bool{
	"navigator": true, "window": true, "globalThis": true,
	"self": true, "top": true, "parent": true, "frames": true,
	"opener": true, "caches": true, "document": true,
	"Reflect": true, "eval": true, "Function": true,
	"setTimeout": true, "setInterval": true,
	"PasswordCredential": true, "FederatedCredential": true,
	"AudioContext": true, "BroadcastChannel": true,
}

func review30Shadowed(code, name string) bool {
	review30ShadowMu.Lock()
	re, ok := review30ShadowCache[name]
	if !ok {
		q := regexp.QuoteMeta(name)
		re = regexp.MustCompile(
			`\b(?:const|let|var|function|class)\s+` + q + `\b` +
				`|\bimport\s+(?:\{[^}]*\b` + q + `\b|` + q + `\b)` +
				`|\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\b` + q + `\b[^()]*\)` +
				`|\([^()]*\b` + q + `\b[^()]*\)\s*=>|\b` + q + `\s*=>` +
				`|\bcatch\s*\(\s*` + q + `\b` +
				`|\b(?:const|let|var)\s*\{[^}]*\b` + q + `\s*(?:[,}=])` +
				`|\b(?:const|let|var)\s*\[[^\]]*\b` + q + `\s*(?:[,=\]])`)
		review30ShadowCache[name] = re
	}
	review30ShadowMu.Unlock()
	return re.MatchString(code)
}

func review30BoundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !(c == '_' || c == '$' || c == '.' ||
		c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c >= 0x80)
}

func review30LiteralAt(literals []string, n int) (string, bool) {
	if n < 0 || n >= len(literals) {
		return "", false
	}
	return literals[n], true
}

func review30LiteralText(literals []string, expr string) (string, bool) {
	out := ""
	for _, p := range review30PlaceholderRe.FindAllStringSubmatch(expr, -1) {
		n, err := strconv.Atoi(p[1])
		if err != nil {
			return "", false
		}
		v, ok := review30LiteralAt(literals, n)
		if !ok {
			return "", false
		}
		out += v
	}
	return out, true
}

func review30Reassigned(code, name string, declAt, declEnd int) bool {
	q := regexp.QuoteMeta(name)
	assignRe := regexp.MustCompile(`\b` + q + `\s*(?:=|\+=|-=|\*=|/=|%=|&&=|\|\|=|\?\?=|\+\+|--)`)
	assigns := 0
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if declAt >= 0 && m[0] >= declAt && m[1] <= declEnd {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') &&
			code[m[1]-1] == '=' {
			continue
		}
		assigns++
	}
	if assigns > 1 || declAt >= 0 && assigns > 0 {
		return true
	}
	other := regexp.MustCompile(
		`(?:\+\+|--)\s*` + q + `\b` +
			`|\bfor\s*\(\s*` + q + `\s+(?:of|in)\b` +
			`|\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\b` + q + `\b[^()]*\)` +
			`|\([^()]*\b` + q + `\b[^()]*\)\s*=>|\b` + q + `\s*=>` +
			`|\b(?:function|class|import|catch)\s*\(?\s*` + q + `\b`)
	for _, m := range other.FindAllStringIndex(code, -1) {
		if declAt >= 0 && m[0] < declEnd && m[1] > declAt {
			continue
		}
		return true
	}
	return false
}

// review30RootAliases substitutes a plain navigator /
// Reflect alias (including a copy of an earlier alias)
// at its member uses, so zzq.credentials.get and
// Rf.get(window, 'navigator') inventory as the direct
// spellings; a reassigned or redeclared alias is never
// substituted. This guard previously tracked only
// credentials/method/constructor aliases, not the
// navigator object itself.
var review30ReflectGetNavDeclRe = regexp.MustCompile(
	`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*Reflect\s*\.\s*get\s*\(\s*(?:window|globalThis|self)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\)`)

func review30RootAliases(code string, literals []string) string {
	type decl struct {
		name, target string
		end          int
	}
	var decls []decl
	targets := map[string]string{"navigator": "navigator", "Reflect": "Reflect"}
	for iter := 0; iter < 4; iter++ {
		added := false
		for _, m := range review30BindRe.FindAllStringSubmatchIndex(code, -1) {
			if !review30BoundaryBefore(code, m[0]) {
				continue
			}
			name := code[m[2]:m[3]]
			rhs := strings.Join(strings.Fields(code[m[4]:m[5]]), "")
			rhs = strings.Trim(rhs, "()")
			// Optional global qualifier: window.navigator.
			for _, q := range []string{"window.", "globalThis.", "self."} {
				rhs = strings.TrimPrefix(rhs, q)
			}
			target, ok := targets[rhs]
			if !ok || review30PlatformRoots[name] {
				continue
			}
			rest := review30SkipSpaceCred(code, m[1])
			if rest < len(code) {
				switch code[rest] {
				case ';', ',', ')', '}', '\n', '\r':
				default:
					continue
				}
			}
			seen := false
			for _, d := range decls {
				if d.name == name {
					seen = true
				}
			}
			if seen {
				continue
			}
			decls = append(decls, decl{name, target, m[1]})
			targets[name] = target
			added = true
		}
		if !added {
			break
		}
	}
	if !review30Shadowed(code, "Reflect") {
		for _, m := range review30ReflectGetNavDeclRe.FindAllStringSubmatchIndex(code, -1) {
			if !review30BoundaryBefore(code, m[0]) {
				continue
			}
			name := code[m[2]:m[3]]
			if review30PlatformRoots[name] {
				continue
			}
			key, ok := review30LiteralText(literals, code[m[4]:m[5]])
			if !ok || key != "navigator" {
				continue
			}
			seen := false
			for _, d := range decls {
				if d.name == name {
					seen = true
				}
			}
			if !seen {
				decls = append(decls, decl{name, "navigator", m[1]})
			}
		}
	}
	for _, d := range decls {
		useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(d.name) + `\s*\.`)
		var out strings.Builder
		last := 0
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if m[0] < d.end || !review30BoundaryBefore(code, m[0]) {
				continue
			}
			if aliasInvalidated(code, d.name, d.end, m[0]) {
				continue
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(d.target + ".")
			last = m[1]
		}
		out.WriteString(code[last:])
		code = out.String()
	}
	return code
}

func review30SkipSpaceCred(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r') {
		i++
	}
	return i
}

// review30StringVars substitutes a string variable
// (declared once, never reassigned, possibly a copy of
// an earlier string variable) at a string-eval argument
// or a Reflect.get key, as the literal it holds.
var (
	review30StringDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:[;,)\n\r]|$)`)
	review30EvalVarArgRe = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(?:eval|Function|setTimeout|setInterval))\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*([,)])`)
	review30ReflectVarKeyRe = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?Reflect\s*\.\s*get\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*,\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*([,)])`)
	review30EvalCallRe = regexp.MustCompile(
		`(?:\(\s*(?:0|void\s+0)\s*,\s*(eval)\s*\)|((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(eval|Function|setTimeout|setInterval))\s*\(`)
	review30ParenCalleeRe = regexp.MustCompile(
		`(?:\(\s*){1,2}((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(?:eval|Function|setTimeout|setInterval|Reflect\s*\.\s*get))\s*(?:\)\s*){1,2}\(`)
)

func review30StringVars(code string, literals []string) string {
	if !strings.Contains(code, "eval") && !strings.Contains(code, "Function") &&
		!strings.Contains(code, "setTimeout") && !strings.Contains(code, "setInterval") &&
		!strings.Contains(code, "Reflect") {
		return code
	}
	type decl struct {
		name, rhs string
		at, end   int
	}
	var decls []decl
	counts := map[string]int{}
	for _, m := range review30StringDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if !review30BoundaryBefore(code, m[0]) {
			continue
		}
		name := code[m[2]:m[3]]
		decls = append(decls, decl{name, code[m[4]:m[5]], m[0], m[1]})
		counts[name]++
	}
	if len(decls) == 0 {
		return code
	}
	type stringVar struct {
		expr string
		end  int
	}
	vars := map[string]stringVar{}
	for _, d := range decls {
		if counts[d.name] != 1 || review30PlatformRoots[d.name] ||
			review30Reassigned(code, d.name, d.at, d.end) {
			continue
		}
		if strings.Contains(d.rhs, "\x01") {
			if _, ok := review30LiteralText(literals, d.rhs); ok {
				vars[d.name] = stringVar{d.rhs, d.end}
			}
			continue
		}
		if prev, ok := vars[d.rhs]; ok && prev.end <= d.at {
			vars[d.name] = stringVar{prev.expr, d.end}
		}
	}
	if len(vars) == 0 {
		return code
	}
	substitute := func(code string, re *regexp.Regexp, paren bool) string {
		matches := re.FindAllStringSubmatchIndex(code, -1)
		if len(matches) == 0 {
			return code
		}
		var out strings.Builder
		last := 0
		for _, m := range matches {
			if m[0] < last || !review30BoundaryBefore(code, m[0]) {
				continue
			}
			v, ok := vars[code[m[4]:m[5]]]
			if !ok || v.end > m[0] {
				continue
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(code[m[2]:m[3]])
			if paren {
				out.WriteString("(")
			}
			out.WriteString(v.expr)
			out.WriteString(code[m[6]:m[7]])
			last = m[1]
		}
		out.WriteString(code[last:])
		return out.String()
	}
	code = substitute(code, review30EvalVarArgRe, true)
	code = substitute(code, review30ReflectVarKeyRe, false)
	return code
}
