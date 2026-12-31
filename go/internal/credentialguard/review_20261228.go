package credentialguard

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Review 2026-12-28 helpers: computed-member spellings
// that resolve to the credential API names, indirect /
// encoded string execution, and alias chains, assignment
// aliases and nested/array/default destructures. Only
// category shapes are ever emitted; decoded strings are
// scan-time only and never retained or printed.

// --- computed members ---------------------------------

var bracketExprRe = regexp.MustCompile(`\[([^\[\]]{1,300})\]`)

// normalizeComputedMembers folds a bracket member whose
// expression statically resolves to an identifier —
// navigator[`cred${"entials"}`], navigator[atob("…")],
// navigator[String.fromCharCode(…)],
// navigator["cred".concat("entials")],
// navigator[decodeURIComponent("%63redentials")] — to
// dot form, so the existing global patterns judge it.
// A lookalike resolved name folds too and then simply
// does not match the credential patterns.
func normalizeComputedMembers(code string, literals []string) string {
	if !strings.Contains(code, "[") {
		return code
	}
	for round := 0; round < 3; round++ {
		changed := false
		code = bracketExprRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := bracketExprRe.FindStringSubmatch(m)
			name, ok := evalComputedExpr(strings.TrimSpace(sub[1]), literals)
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

var (
	placeholderOnlyRe = regexp.MustCompile(
		"^(?:\x01[0-9]+\x02\\s*(?:\\+\\s*)?)+$")
	charCodeRe = regexp.MustCompile(
		`^String\.from(?:CharCode|CodePoint)\(\s*([0-9][0-9,\s]*)\)$`)
	atobRe = regexp.MustCompile(
		`^(?:(?:window|globalThis|self)\s*\.\s*)?atob\(\s*(.+)\)$`)
	decodeURIRe = regexp.MustCompile(
		`^(?:decodeURIComponent|decodeURI|unescape)\(\s*(.+)\)$`)
	concatCallRe = regexp.MustCompile(
		"^\\(?(\x01[0-9]+\x02)\\)?\\.concat\\((.*)\\)$")
	stringCallRe = regexp.MustCompile(`^String\(\s*(.+)\)$`)
)

// evalComputedExpr resolves a static string expression:
// literal concatenation/adjacency, atob, decodeURI*,
// String.fromCharCode, "a".concat("b"), String(…).
func evalComputedExpr(expr string, literals []string) (string, bool) {
	expr = strings.TrimSpace(expr)
	for len(expr) >= 2 && expr[0] == '(' && expr[len(expr)-1] == ')' {
		inner, _ := callArgs(expr, 1)
		if strings.TrimSpace(inner) == "" {
			break
		}
		expr = strings.TrimSpace(inner)
	}
	if placeholderOnlyRe.MatchString(expr) {
		return literalExprValue(expr, literals), true
	}
	if m := charCodeRe.FindStringSubmatch(expr); m != nil {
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
	if m := atobRe.FindStringSubmatch(expr); m != nil {
		inner, ok := evalComputedExpr(m[1], literals)
		if !ok {
			return "", false
		}
		return decodeBase64Text(inner)
	}
	if m := decodeURIRe.FindStringSubmatch(expr); m != nil {
		inner, ok := evalComputedExpr(m[1], literals)
		if !ok {
			return "", false
		}
		decoded, err := url.PathUnescape(inner)
		return decoded, err == nil
	}
	if m := concatCallRe.FindStringSubmatch(expr); m != nil {
		value := literalExprValue(m[1], literals)
		for _, arg := range splitTopLevel(m[2]) {
			part, ok := evalComputedExpr(arg, literals)
			if !ok {
				return "", false
			}
			value += part
		}
		return value, true
	}
	if m := stringCallRe.FindStringSubmatch(expr); m != nil {
		return evalComputedExpr(m[1], literals)
	}
	// Concatenation of static parts: atob("…") + "x".
	if parts := splitTopLevelPlus(expr); len(parts) > 1 {
		var b strings.Builder
		for _, part := range parts {
			value, ok := evalComputedExpr(part, literals)
			if !ok {
				return "", false
			}
			b.WriteString(value)
		}
		return b.String(), true
	}
	return "", false
}

// splitTopLevelPlus splits at top-level '+' operators.
func splitTopLevelPlus(expr string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '+':
			if depth == 0 {
				out = append(out, expr[start:i])
				start = i + 1
			}
		}
	}
	return append(out, expr[start:])
}

func decodeBase64Text(value string) (string, bool) {
	value = strings.Join(strings.Fields(value), "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(value); err == nil {
			return string(raw), true
		}
	}
	return "", false
}

// --- indirect / encoded string execution --------------

var (
	functionNoNewRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`Function\s*\(`)
	evalCallApplyRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`(eval|setTimeout|setInterval)\s*\.\s*(call|apply)\s*\(`)
	evalDirectRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`(?:eval|setTimeout|setInterval)\s*\)?\s*\(`)
	evalAliasDeclRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` +
			qualifier + `(eval|setTimeout|setInterval)`)
	importDataRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:import|importScripts)\s*\(\s*` + literalExpr)
	documentWriteRe = regexp.MustCompile(
		`(?:^|[^\w$.])document\s*\.\s*(?:write|writeln)\s*\(`)
)

// scanIndirectStringEval inventories code executed from a
// string through the spellings scanStringEval does not
// reach: Function(…) without new, eval.call/apply, an
// eval alias, eval of an encoded string (atob /
// fromCharCode), a data: URL dynamic import, and a
// document.write of a script element. A plain string, a
// lookalike foo.eval, an inert innerHTML script and a
// remote import stay quiet.
func scanIndirectStringEval(code string, literals []string,
	scanInner func(string)) {
	// Function("…")() — the constructor called as a
	// function; the new spelling is already handled.
	for _, m := range functionNoNewRe.FindAllStringSubmatchIndex(code, -1) {
		if before := strings.TrimSpace(code[:m[0]]); strings.HasSuffix(before, "new") {
			continue
		}
		args, argsEnd := callArgs(code, m[1])
		parts := splitTopLevel(args)
		if len(parts) == 0 {
			continue
		}
		if body, ok := literalConcatValue(parts[len(parts)-1], literals); ok {
			scanInner(laneEFunctionParamPrelude(code, argsEnd, parts, literals) + body)
		}
	}
	// eval.call(null, "…") / eval.apply(null, ["…"]).
	for _, m := range evalCallApplyRe.FindAllStringSubmatchIndex(code, -1) {
		// A shadowed bare eval/setTimeout is a local
		// function, not the platform one (2026-12-30).
		if !strings.Contains(code[m[0]:m[2]], ".") &&
			review30Shadowed(code, code[m[2]:m[3]]) {
			continue
		}
		args, _ := callArgs(code, m[1])
		arg, _ := argAt(args, 1)
		arg = strings.TrimSpace(arg)
		if code[m[4]:m[5]] == "apply" &&
			strings.HasPrefix(arg, "[") && strings.HasSuffix(arg, "]") {
			arg, _ = argAt(arg[1:len(arg)-1], 0)
		}
		if inner, ok := evalComputedExpr(arg, literals); ok {
			scanInner(inner)
		}
	}
	// eval(atob("…")) / eval(String.fromCharCode(…)):
	// encoded code with no credential word in the snippet.
	// Plain literal arguments are scanStringEval's.
	for _, m := range evalDirectRe.FindAllStringSubmatchIndex(code, -1) {
		args, _ := callArgs(code, m[1])
		arg, _ := argAt(args, 0)
		if _, plain := literalConcatValue(arg, literals); plain {
			continue
		}
		if inner, ok := evalComputedExpr(arg, literals); ok {
			scanInner(inner)
		}
	}
	// const e = eval; e("…") — until reassigned.
	for _, m := range evalAliasDeclRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if shadowNames[name] {
			continue
		}
		rest := strings.TrimLeft(code[m[1]:], " \t\r\n")
		if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "(") {
			continue // e = eval.something / eval(…) result
		}
		useRe := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\s*\(`)
		for _, use := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if use[0] < m[1] || aliasInvalidated(code, name, m[1], use[0]) {
				continue
			}
			args, _ := callArgs(code, use[1])
			arg, _ := argAt(args, 0)
			if inner, ok := evalComputedExpr(arg, literals); ok {
				scanInner(inner)
			}
		}
	}
	// import("data:text/javascript,…") executes the code
	// in the URL; a remote import's code is not recorded.
	for _, m := range importDataRe.FindAllStringSubmatchIndex(code, -1) {
		value := literalExprValue(code[m[2]:m[3]], literals)
		if inner, ok := dataURLCode(value); ok {
			scanInner(inner)
		}
	}
	// document.write("<script>…<\/script>") runs as the
	// parser reaches it; script text assigned to
	// innerHTML does not, and is not handled here.
	for _, m := range documentWriteRe.FindAllStringSubmatchIndex(code, -1) {
		args, _ := callArgs(code, m[1])
		for _, arg := range splitTopLevel(args) {
			value, ok := evalComputedExpr(arg, literals)
			if !ok || !strings.Contains(strings.ToLower(value), "<script") {
				continue
			}
			for _, snippet := range extractJS(value) {
				scanInner(snippet)
			}
		}
	}
}

// dataURLCode extracts the code of a data: JavaScript
// URL, percent- or base64-encoded.
func dataURLCode(value string) (string, bool) {
	if !strings.HasPrefix(strings.ToLower(value), "data:") {
		return "", false
	}
	rest := value[len("data:"):]
	comma := strings.Index(rest, ",")
	if comma < 0 {
		return "", false
	}
	meta, data := strings.ToLower(rest[:comma]), rest[comma+1:]
	if meta != "" && !strings.Contains(meta, "javascript") &&
		!strings.Contains(meta, "ecmascript") {
		return "", false
	}
	if strings.HasSuffix(meta, ";base64") {
		return decodeBase64Text(data)
	}
	decoded, err := url.PathUnescape(data)
	return decoded, err == nil
}

// --- alias chains / assignment / nested destructure ---

var (
	assignMethodRe = regexp.MustCompile(
		`(?:^|[^\w$.])([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` + qualifier +
			`navigator\s*\)?\s*\.\s*credentials\s*\.\s*(get|store)`)
	assignCredRe = regexp.MustCompile(
		`(?:^|[^\w$.])([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` + qualifier +
			`navigator\s*\)?\s*\.\s*credentials`)
	assignCtorRe = regexp.MustCompile(
		`(?:^|[^\w$.])([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` + qualifier +
			`(PasswordCredential|FederatedCredential)`)
	nestedDestructureRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s*\{\s*navigator\s*:\s*\{\s*credentials\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^}]*)?\}\s*\}\s*=\s*\(?\s*` +
			qualifier + `(?:window|globalThis|self)`)
	defaultDestructureRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s*\{\s*(credentials|get|store)\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=(?:[^{}]|\{[^{}]*\})*\}\s*=\s*\(?\s*` +
			qualifier + `navigator(\s*\.\s*credentials)?`)
	arrayDestructureRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s*\[([^\]]*)\]\s*=\s*\[([^\]]*)\]`)
	chainDeclRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)(\s*\.\s*(get|store))?`)
	chainAssignRe = regexp.MustCompile(
		`(?:^|[^\w$.])([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)(\s*\.\s*(get|store))?`)
)

// extendAliases adds the alias spellings findAliases does
// not reach: assignment aliases (let c; c =
// navigator.credentials), chains (const d = c), nested
// destructures ({navigator:{credentials:c}} = window),
// destructures with defaults ({credentials:c={}}), and
// array destructures (const [c] = [navigator.credentials]).
// Reassignment invalidation is judged by the existing
// aliasInvalidated check at each use.
func extendAliases(code string, set *aliasSet) {
	add := func(list *[]aliasDecl, name, kind string, declEnd int) {
		if name == "" || shadowNames[name] {
			return
		}
		for _, existing := range *list {
			if existing.name == name && existing.kind == kind {
				return
			}
		}
		*list = append(*list, aliasDecl{name, kind, declEnd})
		if kind == "PasswordCredential" || kind == "FederatedCredential" {
			set.ctors[name] = kind
		}
	}
	rhsEnds := func(end int) bool {
		rest := strings.TrimLeft(code[end:], " \t\r\n")
		return rest == "" || (!strings.HasPrefix(rest, ".") &&
			!strings.HasPrefix(rest, "(") && !isIdentByte(rest[0]))
	}
	for _, m := range assignMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		if rhsEnds(m[1]) {
			add(&set.methods, code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range assignCredRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		if rhsEnds(m[1]) {
			add(&set.creds, code[m[2]:m[3]], "", m[1])
		}
	}
	for _, m := range assignCtorRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], code[m[4]:m[5]]) {
			continue
		}
		if rhsEnds(m[1]) {
			add(&set.ctorList, code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range nestedDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		name := "credentials"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		if rhsEnds(m[1]) {
			add(&set.creds, name, "", m[1])
		}
	}
	// Nested destructures in any entry position,
	// duplicates included (2026-12-29b).
	for _, alias := range nestedCredAliases(code) {
		if rhsEnds(alias.declEnd) {
			add(&set.creds, alias.name, "", alias.declEnd)
		}
	}
	for _, m := range defaultDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		key, name, viaCreds := code[m[2]:m[3]], code[m[4]:m[5]], m[6] >= 0
		if !rhsEnds(m[1]) {
			continue
		}
		switch {
		case key == "credentials" && !viaCreds:
			add(&set.creds, name, "", m[1])
		case (key == "get" || key == "store") && viaCreds:
			add(&set.methods, name, key, m[1])
		}
	}
	for _, m := range arrayDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		names := strings.Split(code[m[2]:m[3]], ",")
		values := strings.Split(code[m[4]:m[5]], ",")
		for i := 0; i < len(names) && i < len(values); i++ {
			name := strings.TrimSpace(names[i])
			if j := strings.Index(name, "="); j >= 0 {
				name = strings.TrimSpace(name[:j])
			}
			if !identRe.MatchString(name) {
				continue
			}
			classifyAliasRHS(strings.TrimSpace(values[i]), name, m[1], set, add)
		}
	}
	// Chains, iterated so const d = c; const e = d works.
	// A source alias reassigned before the chain
	// declaration no longer names the credential object.
	for round := 0; round < 4; round++ {
		before := len(set.creds) + len(set.methods) + len(set.ctorList)
		for _, re := range []*regexp.Regexp{chainDeclRe, chainAssignRe} {
			for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
				name, source := code[m[2]:m[3]], code[m[4]:m[5]]
				if name == source || !rhsEnds(m[1]) {
					continue
				}
				member := ""
				if m[6] >= 0 {
					member = code[m[8]:m[9]]
				}
				for _, src := range set.creds {
					if src.name != source ||
						aliasInvalidated(code, source, src.declEnd, m[0]) {
						continue
					}
					if member != "" {
						add(&set.methods, name, member, m[1])
					} else {
						add(&set.creds, name, "", m[1])
					}
				}
				if member != "" {
					continue
				}
				for _, src := range set.methods {
					if src.name == source &&
						!aliasInvalidated(code, source, src.declEnd, m[0]) {
						add(&set.methods, name, src.kind, m[1])
					}
				}
				for _, src := range set.ctorList {
					if src.name == source &&
						!aliasInvalidated(code, source, src.declEnd, m[0]) {
						add(&set.ctorList, name, src.kind, m[1])
					}
				}
			}
		}
		if len(set.creds)+len(set.methods)+len(set.ctorList) == before {
			break
		}
	}
}

// classifyAliasRHS judges one array-destructure element
// value against the credential objects.
func classifyAliasRHS(value, name string, declEnd int, set *aliasSet,
	add func(list *[]aliasDecl, name, kind string, declEnd int)) {
	value = strings.TrimSpace(strings.TrimPrefix(value, "("))
	value = strings.TrimSuffix(value, ")")
	for _, q := range []string{"window.", "globalThis.", "self.", "top.", "parent."} {
		value = strings.TrimPrefix(value, q)
	}
	switch value {
	case "navigator.credentials":
		add(&set.creds, name, "", declEnd)
	case "navigator.credentials.get":
		add(&set.methods, name, "get", declEnd)
	case "navigator.credentials.store":
		add(&set.methods, name, "store", declEnd)
	case "PasswordCredential", "FederatedCredential":
		add(&set.ctorList, name, value, declEnd)
	}
}
