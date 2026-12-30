package credentialguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-28 second pass: container / sequence /
// await aliases, variable computed-member keys, options
// and provider values held in simple variables, and
// encoded or destructured string execution. Only category
// shapes are emitted; values are scan-time only.

// --- variable computed-member keys --------------------

var (
	varDeclExprRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*`)
	bracketIdentRe = regexp.MustCompile(`\[([A-Za-z_$][A-Za-z0-9_$]*)\]`)
)

// normalizeVariableMembers folds navigator[k] to
// navigator.credentials when k is a simple string
// variable (literal, concatenation or atob) that has not
// been reassigned before the use.
func normalizeVariableMembers(code string, literals []string) string {
	if !strings.Contains(code, "[") {
		return code
	}
	type decl struct {
		name, value string
		end         int
	}
	var decls []decl
	for _, m := range varDeclExprRe.FindAllStringSubmatchIndex(code, -1) {
		rest := code[m[1]:]
		end := len(rest)
		depth := 0
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case ';', ',':
				if depth == 0 {
					end = i
					i = len(rest)
				}
			}
		}
		value, ok := evalComputedExpr(strings.TrimSpace(rest[:end]), literals)
		if ok && identRe.MatchString(value) {
			decls = append(decls, decl{code[m[2]:m[3]], value, m[1] + end})
		}
	}
	if len(decls) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range bracketIdentRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		var chosen *decl
		for i := range decls {
			if decls[i].name == name && decls[i].end <= m[0] {
				chosen = &decls[i]
			}
		}
		if chosen == nil ||
			aliasInvalidated(code, name, chosen.end, m[0]) {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString("." + chosen.value)
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// --- container / sequence / await aliases -------------

var (
	indirectCredDeclRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+|\(\s*[^,()]+,\s*)` +
			qualifier + `navigator\s*\.\s*credentials(?:\s*\.\s*(get|store))?`)
	indirectCtorDeclRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+|\(\s*[^,()]+,\s*)` +
			qualifier + `(PasswordCredential|FederatedCredential)`)
	arrayContainerRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[([^\]]*)\]`)
	objectContainerRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\{([^{}]*)\}`)
	memberAssignRe = regexp.MustCompile(
		`(?:^|[^\w$.])([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\[\s*[0-9]+\s*\]))\s*=\s*\(?\s*` +
			qualifier + `(navigator\s*\.\s*credentials(?:\s*\.\s*(?:get|store))?|PasswordCredential|FederatedCredential)`)
	credRHSRe = regexp.MustCompile(
		`^\(?\s*` + qualifier +
			`(navigator\s*\.\s*credentials(?:\s*\.\s*(get|store))?|PasswordCredential|FederatedCredential)\s*\)?$`)
)

// extendAliasesB adds container aliases
// (const a=[navigator.credentials]; a[0].get(…),
// const o={c:navigator.credentials}; o.c.get(…),
// o.c = navigator.credentials) and sequence/await
// aliases (const c=(0,navigator.credentials),
// const c=await navigator.credentials). Reassignment of
// the container or the member invalidates at use time
// via aliasInvalidated.
func extendAliasesB(code string, set *aliasSet) {
	add := func(list *[]aliasDecl, name, kind string, declEnd int) {
		base := name
		if i := strings.IndexAny(base, ".["); i >= 0 {
			base = base[:i]
		}
		if name == "" || shadowNames[base] {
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
	classify := func(value, name string, declEnd int) {
		m := credRHSRe.FindStringSubmatch(strings.TrimSpace(value))
		if m == nil {
			return
		}
		switch {
		case m[2] != "":
			add(&set.methods, name, m[2], declEnd)
		case strings.Contains(m[1], "credentials"):
			add(&set.creds, name, "", declEnd)
		default:
			add(&set.ctorList, name, strings.TrimSpace(m[1]), declEnd)
		}
	}
	for _, m := range indirectCredDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if !rhsEnds(m[1]) && !strings.HasPrefix(
			strings.TrimLeft(code[m[1]:], " \t\r\n"), ")") {
			continue
		}
		if m[4] >= 0 {
			add(&set.methods, code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		} else {
			add(&set.creds, code[m[2]:m[3]], "", m[1])
		}
	}
	for _, m := range indirectCtorDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if rhsEnds(m[1]) || strings.HasPrefix(
			strings.TrimLeft(code[m[1]:], " \t\r\n"), ")") {
			add(&set.ctorList, code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range arrayContainerRe.FindAllStringSubmatchIndex(code, -1) {
		base := code[m[2]:m[3]]
		for i, element := range splitTopLevel(code[m[4]:m[5]]) {
			classify(element, base+"["+itoa(i)+"]", m[1])
		}
	}
	for _, m := range objectContainerRe.FindAllStringSubmatchIndex(code, -1) {
		base := code[m[2]:m[3]]
		for _, entry := range splitTopLevel(code[m[4]:m[5]]) {
			key, value, ok := strings.Cut(entry, ":")
			key = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(key), "."))
			if ok && identRe.MatchString(key) {
				classify(value, base+"."+key, m[1])
			}
		}
	}
	for _, m := range memberAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if rhsEnds(m[1]) {
			name := strings.NewReplacer(" ", "", "\t", "").Replace(code[m[2]:m[3]])
			classify(code[m[4]:m[5]], name, m[1])
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

// --- variable options / provider / credential ---------

type simpleVar struct {
	name       string
	value      string
	start, end int
}

// simpleVars collects const/let/var declarations whose
// value is an object/array literal, a string literal
// expression, or a credential construction.
func simpleVars(code string) []simpleVar {
	var out []simpleVar
	for _, m := range varDeclExprRe.FindAllStringSubmatchIndex(code, -1) {
		rest := code[m[1]:]
		trimmed := strings.TrimLeft(rest, " \t\r\n")
		start := m[1] + (len(rest) - len(trimmed))
		end := start
		switch {
		case strings.HasPrefix(trimmed, "{") ||
			strings.HasPrefix(trimmed, "[") ||
			strings.HasPrefix(trimmed, "("):
			depth := 0
			for i := 0; i < len(trimmed); i++ {
				switch trimmed[i] {
				case '{', '[', '(':
					depth++
				case '}', ']', ')':
					depth--
					if depth == 0 {
						end = start + i + 1
						i = len(trimmed)
					}
				}
			}
		case strings.HasPrefix(trimmed, "\x01"):
			// Literal or literal concatenation.
			consumed := 0
			for {
				loc := placeholderRe.FindStringIndex(trimmed[consumed:])
				if loc == nil || loc[0] > 2 {
					break
				}
				consumed += loc[1]
				restAfter := strings.TrimLeft(trimmed[consumed:], " \t\r\n")
				if !strings.HasPrefix(restAfter, "+") {
					break
				}
				consumed = len(trimmed) - len(restAfter) + 1
			}
			end = start + consumed
		case strings.HasPrefix(trimmed, "new "):
			if open := strings.Index(trimmed, "("); open >= 0 {
				_, argsEnd := callArgs(trimmed, open+1)
				end = start + argsEnd
			}
		}
		if end > start {
			out = append(out, simpleVar{code[m[2]:m[3]],
				code[start:end], m[0], end})
		}
	}
	return out
}

// expandSimpleVars substitutes simple variables in an
// argument text: a whole-argument variable, a spread
// variable, and a value-position variable
// (provider: p). A variable reassigned before the use
// is not expanded. It also returns the declaration span
// of a whole-argument construction so the caller can
// avoid counting it twice.
func expandSimpleVars(code, text string, usePos int) (string, int, int) {
	vars := simpleVars(code)
	lookup := func(name string) *simpleVar {
		var chosen *simpleVar
		for i := range vars {
			if vars[i].name == name && vars[i].end <= usePos {
				chosen = &vars[i]
			}
		}
		if chosen == nil ||
			aliasInvalidated(code, name, chosen.end, usePos) {
			return nil
		}
		return chosen
	}
	declStart, declEnd := -1, -1
	if trimmed := strings.TrimSpace(text); identRe.MatchString(trimmed) {
		if v := lookup(trimmed); v != nil {
			if strings.HasPrefix(v.value, "new ") {
				declStart, declEnd = v.start, v.end
			}
			text = v.value
		}
	}
	for round := 0; round < 3; round++ {
		changed := false
		// Spread: ...opts -> ...{...}
		text = regexp.MustCompile(`\.\.\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`).
			ReplaceAllStringFunc(text, func(m string) string {
				name := regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*$`).
					FindString(m)
				if v := lookup(name); v != nil &&
					strings.HasPrefix(v.value, "{") {
					changed = true
					return "..." + v.value
				}
				return m
			})
		// Value position: provider: p / providers: p
		text = regexp.MustCompile(
			`((?:provider|providers)\s*:\s*)([A-Za-z_$][A-Za-z0-9_$]*)`).
			ReplaceAllStringFunc(text, func(m string) string {
				sub := regexp.MustCompile(
					`((?:provider|providers)\s*:\s*)([A-Za-z_$][A-Za-z0-9_$]*)`).
					FindStringSubmatch(m)
				if v := lookup(sub[2]); v != nil {
					changed = true
					return sub[1] + v.value
				}
				return m
			})
		if !changed {
			break
		}
	}
	return text, declStart, declEnd
}

// --- encoded Function / destructured eval -------------

var (
	functionAnyRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`Function\s*\(`)
	reflectApplyEvalRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`Reflect\s*\.\s*apply\s*\(`)
	evalDestructureRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s*\{\s*eval\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\}\s*=\s*` +
			qualifier + `(?:window|globalThis|self)`)
	evalArrayRe = regexp.MustCompile(
		`(?:^|[^\w$.])(?:const|let|var)\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*` +
			qualifier + `(?:eval|setTimeout|setInterval)\s*\]`)
	evalBindRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`(?:eval|setTimeout|setInterval)\s*\.\s*bind\s*\(`)
)

// scanIndirectStringEvalB covers Function(atob(…)),
// Reflect.apply(eval, …), destructured/array eval
// aliases, and setTimeout.bind(null, "…")().
func scanIndirectStringEvalB(code string, literals []string,
	scanInner func(string)) {
	for _, m := range functionAnyRe.FindAllStringSubmatchIndex(code, -1) {
		args, _ := callArgs(code, m[1])
		parts := splitTopLevel(args)
		if len(parts) == 0 {
			continue
		}
		body := parts[len(parts)-1]
		if _, plain := literalConcatValue(body, literals); plain {
			continue // literal body is scanStringEval's
		}
		if inner, ok := evalComputedExpr(body, literals); ok {
			scanInner(inner)
		}
	}
	for _, m := range reflectApplyEvalRe.FindAllStringSubmatchIndex(code, -1) {
		// A shadowed bare Reflect is a local object
		// (2026-12-30).
		if !strings.Contains(code[m[0]:m[0]+strings.Index(code[m[0]:m[1]], "Reflect")], ".") &&
			review30Shadowed(code, "Reflect") {
			continue
		}
		args, _ := callArgs(code, m[1])
		fn, _ := argAt(args, 0)
		fn = strings.TrimSpace(fn)
		for _, q := range []string{"window.", "globalThis.", "self."} {
			fn = strings.TrimPrefix(fn, q)
		}
		if fn != "eval" && fn != "setTimeout" && fn != "setInterval" {
			continue
		}
		list, _ := argAt(args, 2)
		list = strings.TrimSpace(list)
		if strings.HasPrefix(list, "[") && strings.HasSuffix(list, "]") {
			first, _ := argAt(list[1:len(list)-1], 0)
			if inner, ok := evalComputedExpr(first, literals); ok {
				scanInner(inner)
			}
		}
	}
	for _, m := range evalBindRe.FindAllStringSubmatchIndex(code, -1) {
		args, argsEnd := callArgs(code, m[1])
		rest := strings.TrimLeft(code[argsEnd:], " \t\r\n")
		if !strings.HasPrefix(rest, "(") &&
			!strings.HasPrefix(rest, "?.(") {
			continue // bound but not called here
		}
		arg, _ := argAt(args, 1)
		if inner, ok := evalComputedExpr(arg, literals); ok {
			scanInner(inner)
		}
	}
	type evalAlias struct {
		name string
		end  int
	}
	var aliases []evalAlias
	for _, m := range evalDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		name := "eval"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		aliases = append(aliases, evalAlias{name, m[1]})
	}
	for _, m := range evalArrayRe.FindAllStringSubmatchIndex(code, -1) {
		aliases = append(aliases, evalAlias{code[m[2]:m[3]], m[1]})
	}
	for _, alias := range aliases {
		if shadowNames[alias.name] {
			continue
		}
		useRe := regexp.MustCompile(`(?:^|[^\w$.])` +
			regexp.QuoteMeta(alias.name) + `\s*\(`)
		for _, use := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if use[0] < alias.end ||
				aliasInvalidated(code, alias.name, alias.end, use[0]) {
				continue
			}
			args, _ := callArgs(code, use[1])
			arg, _ := argAt(args, 0)
			if inner, ok := evalComputedExpr(arg, literals); ok {
				scanInner(inner)
			}
		}
	}
}
