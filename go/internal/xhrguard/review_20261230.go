package xhrguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Review 2026-12-30 wave4: Reflect.apply, Reflect.set and
// string-eval through .call/.apply. The 2026-12-29c pass
// canonicalised Reflect.get and direct eval/Function/
// setTimeout string forms, but Reflect.apply(x.open, x,
// [...]) hid the open() entirely, Reflect.set(x,
// "withCredentials", true) downgraded a credentialed call
// to the quiet verdict, and eval.call(window, '...') /
// setTimeout.apply(window, ['...']) hid the executed
// string. Each is rewritten to the plain spelling the
// scan already judges: target.apply(thisArg, [...]),
// head.withCredentials = (value), and the decoded string
// spliced as live code. Aliases of Reflect, Reflect.apply,
// Reflect.set and the eval sources are tracked the same
// conservative way as in the 29c pass: a shadowed
// Reflect/eval, a non-global owner (obj.Reflect, obj.eval),
// a reassigned alias, a use before its alias assignment,
// or a dynamic argument is never guessed.

func rewrite20261230(code string) string {
	if !strings.Contains(code, "Reflect") &&
		!strings.Contains(code, "eval") &&
		!strings.Contains(code, "Function") &&
		!strings.Contains(code, "setTimeout") &&
		!strings.Contains(code, "setInterval") {
		return code
	}
	for iter := 0; iter < 64; iter++ {
		next, ok := rewrite20261230Once(code)
		if !ok {
			return code
		}
		code = next
	}
	return code
}

// r30Aliases maps alias name to what it names: "Reflect",
// "Reflect.apply", "Reflect.set", or an eval source name.
func r30Aliases(code string, spans [][2]int,
	declared map[string]bool) map[string]c29Alias {
	plain, compound := c29AssignCounts(code, spans)
	out := map[string]c29Alias{}
	add := func(aliases []c29Alias) {
		for _, a := range c29ValidAliases(aliases, plain, compound) {
			out[a.name] = a
		}
	}
	add(c29SourceAliases(code, spans, declared, []string{"Reflect"}))
	add(c29SourceAliases(code, spans, declared, c29EvalSources))
	// const a = Reflect.apply / window.Reflect.set, and
	// const a = R.apply through a Reflect alias.
	var memberAliases []c29Alias
	collect := func(re *regexp.Regexp, bareShadow string) {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if c29InSpans(spans, m[0]) {
				continue
			}
			if p := c29PrevNonSpace(code, m[0]); p >= 0 && code[p] == '.' {
				continue
			}
			qual := ""
			if m[4] >= 0 {
				qual = code[m[4]:m[5]]
			}
			if qual == "" && bareShadow != "" && declared[bareShadow] {
				continue
			}
			if qual != "" && declared[qual] {
				continue
			}
			memberAliases = append(memberAliases, c29Alias{
				code[m[2]:m[3]], "Reflect." + code[m[6]:m[7]], m[1], true})
		}
	}
	collect(regexcache.MustCompile(`(`+c29Ident+`)\s*=\s*(?:\(\s*)*`+
		`(?:(window|globalThis|self)\s*(?:\.|\?\.)\s*)?Reflect\s*(?:\.|\?\.)\s*(apply|set)`+
		`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`), "Reflect")
	for name, a := range out {
		if a.repl != "Reflect" {
			continue
		}
		collect(regexcache.MustCompile(`(`+c29Ident+`)\s*=\s*(?:\(\s*)*`+
			`()(?:`+regexp.QuoteMeta(name)+`)\s*(?:\.|\?\.)\s*(apply|set)`+
			`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`), "")
	}
	add(memberAliases)
	return out
}

// r30CommentSpans returns comment spans outside literals,
// so a candidate spelled in a comment is never rewritten
// into live code.
func r30CommentSpans(code string, literals [][2]int) [][2]int {
	var spans [][2]int
	i := 0
	for i < len(code) {
		if c29InSpans(literals, i) {
			for _, s := range literals {
				if i >= s[0] && i < s[1] {
					i = s[1]
					break
				}
			}
			continue
		}
		if code[i] == '/' && i+1 < len(code) && code[i+1] == '/' {
			j := i
			for j < len(code) && code[j] != '\n' {
				j++
			}
			spans = append(spans, [2]int{i, j})
			i = j
			continue
		}
		if code[i] == '/' && i+1 < len(code) && code[i+1] == '*' {
			j := strings.Index(code[i+2:], "*/")
			if j < 0 {
				spans = append(spans, [2]int{i, len(code)})
				break
			}
			spans = append(spans, [2]int{i, i + j + 4})
			i += j + 4
			continue
		}
		i++
	}
	return spans
}

// r30Qualifier reports whether the token at start is bare
// or qualified through the global object; anything else
// (obj.Reflect, a.window.eval) is not the global.
func r30Qualifier(code string, start int, declared map[string]bool) bool {
	p := c29PrevNonSpace(code, start)
	if p < 0 || code[p] != '.' {
		return true // bare
	}
	q := p
	if q >= 1 && code[q-1] == '?' {
		q--
	}
	qs := q
	for qs > 0 && c29IdentByte(code[qs-1]) {
		qs--
	}
	qual := code[qs:q]
	if qual != "window" && qual != "globalThis" && qual != "self" {
		return false
	}
	if declared[qual] {
		return false
	}
	if p := c29PrevNonSpace(code, qs); p >= 0 && code[p] == '.' {
		return false
	}
	return true
}

// r30Start backs a qualified token's start up to its
// global qualifier, so window.eval.call(...) is replaced
// whole rather than leaving a dangling "window.".
func r30Start(code string, start int) int {
	p := c29PrevNonSpace(code, start)
	if p < 0 || code[p] != '.' {
		return start
	}
	q := p
	if q >= 1 && code[q-1] == '?' {
		q--
	}
	for q > 0 && c29IdentByte(code[q-1]) {
		q--
	}
	return q
}

// r30Accessor parses .member / ?.member / ["mem"+"ber"]
// after a token ending at end, then the call's '('.
// It returns the member name and the '(' index.
func r30Accessor(code string, end int) (string, int, bool) {
	j := c29SkipSpace(code, end)
	var member string
	switch {
	case j < len(code) && code[j] == '.':
		j = c29SkipSpace(code, j+1)
		k := j
		for k < len(code) && c29IdentByte(code[k]) {
			k++
		}
		if k == j {
			return "", 0, false
		}
		member, j = code[j:k], k
	case j+1 < len(code) && code[j] == '?' && code[j+1] == '.':
		return r30Accessor(code, j+1)
	case j < len(code) && code[j] == '[':
		a := c29SkipSpace(code, j+1)
		value, litEnd, ok := c29ParseLiteralConcat(code, a)
		if !ok {
			return "", 0, false
		}
		j = c29SkipSpace(code, litEnd)
		if j >= len(code) || code[j] != ']' {
			return "", 0, false
		}
		member, j = value, j+1
	default:
		return "", 0, false
	}
	j = c29SkipSpace(code, j)
	if j+1 < len(code) && code[j] == '?' && code[j+1] == '.' {
		j = c29SkipSpace(code, j+2)
	}
	if j >= len(code) || code[j] != '(' {
		return "", 0, false
	}
	return member, j, true
}

// r30Chain canonicalises a plain dotted chain argument,
// or reports it is not one.
func r30Chain(text string) (string, bool) {
	chain := strings.TrimSpace(text)
	chain = strings.ReplaceAll(chain, "?.", ".")
	chain = strings.ReplaceAll(chain, " ", "")
	chain = strings.ReplaceAll(chain, "\t", "")
	if !c29ChainRe.MatchString(chain) ||
		c29ChainRe.FindString(chain) != chain {
		return "", false
	}
	if chain == "this" || chain == "super" ||
		strings.HasPrefix(chain, "this.") {
		return "", false
	}
	return chain, true
}

// r30ReflectCall rewrites one Reflect.apply / Reflect.set
// call whose '(' is at open; start is the callee start.
func r30ReflectCall(code string, start, open int, member string) (string, bool) {
	close := c29MatchingParen(code, open)
	if close < 0 {
		return code, false
	}
	args := c29TopLevelArgs(code, open, close)
	if len(args) != 3 {
		return code, false
	}
	arg := func(i int) string {
		return strings.TrimSpace(code[args[i][0]:args[i][1]])
	}
	switch member {
	case "apply":
		target, ok := r30Chain(arg(0))
		if !ok || !strings.HasSuffix(target, ".open") {
			return code, false
		}
		if _, ok := r30Chain(arg(1)); !ok {
			return code, false
		}
		if !strings.HasPrefix(arg(2), "[") {
			return code, false // dynamic argument list
		}
		return code[:start] + target + ".apply(" + arg(1) +
			", " + arg(2) + ")" + code[close+1:], true
	case "set":
		head, ok := r30Chain(arg(0))
		if !ok {
			return code, false
		}
		a := c29SkipSpace(code, args[1][0])
		name, litEnd, ok := c29ParseLiteralConcat(code, a)
		if !ok || name != "withCredentials" ||
			strings.TrimSpace(code[litEnd:args[1][1]]) != "" {
			return code, false
		}
		if arg(2) == "" {
			return code, false
		}
		return code[:start] + head + ".withCredentials = (" +
			arg(2) + ")" + code[close+1:], true
	}
	return code, false
}

// r30MatchingBracket returns the ']' matching the '[' at
// open, respecting literals and comments.
func r30MatchingBracket(code string, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '\'', '"', '`':
			if _, end, ok := c29ParseLiteral(code, i); ok {
				i = end - 1
			}
		case '/':
			if i+1 < len(code) && code[i+1] == '/' {
				for i < len(code) && code[i] != '\n' {
					i++
				}
				i--
			} else if i+1 < len(code) && code[i+1] == '*' {
				j := strings.Index(code[i+2:], "*/")
				if j < 0 {
					return -1
				}
				i += j + 3
			}
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// r30EvalCall rewrites one eval/Function/setTimeout/
// setInterval .call/.apply whose '(' is at open, splicing
// its literal code argument as live code.
func r30EvalCall(code string, start, open int, src, member string) (string, bool) {
	close := c29MatchingParen(code, open)
	if close < 0 {
		return code, false
	}
	args := c29TopLevelArgs(code, open, close)
	var span [2]int
	switch member {
	case "call":
		if len(args) < 2 {
			return code, false
		}
		span = args[1]
		if src == "Function" {
			span = args[len(args)-1]
		}
	case "apply":
		if len(args) != 2 {
			return code, false
		}
		a := c29SkipSpace(code, args[1][0])
		if a >= len(code) || code[a] != '[' {
			return code, false
		}
		end := r30MatchingBracket(code, a)
		if end < 0 || strings.TrimSpace(code[end+1:args[1][1]]) != "" {
			return code, false
		}
		elems := c29TopLevelArgs(code, a, end)
		span = elems[0]
		if src == "Function" {
			span = elems[len(elems)-1]
		}
	default:
		return code, false
	}
	a := c29SkipSpace(code, span[0])
	value, litEnd, ok := c29ParseLiteralConcat(code, a)
	if !ok || strings.TrimSpace(code[litEnd:span[1]]) != "" ||
		len(value) > 1<<18 {
		return code, false
	}
	return code[:start] + "(()=>{" + value + "})" + code[close+1:], true
}

func rewrite20261230Once(code string) (string, bool) {
	spans := c29LiteralSpans(code)
	comments := r30CommentSpans(code, spans)
	declared := c29Declared(code, spans)
	aliases := r30Aliases(code, spans, declared)
	for i := 0; i < len(code); {
		if !c29IdentByte(code[i]) || code[i] >= '0' && code[i] <= '9' {
			i++
			continue
		}
		j := i
		for j < len(code) && c29IdentByte(code[j]) {
			j++
		}
		word, start := code[i:j], i
		i = j
		if c29InSpans(spans, start) || c29InSpans(comments, start) {
			continue
		}
		alias, isAlias := aliases[word]
		if isAlias && start < alias.from {
			isAlias = false
		}
		// Reflect / R .apply/.set, and a direct a(...)/s(...)
		// through a Reflect.apply / Reflect.set alias.
		if word == "Reflect" || isAlias && alias.repl == "Reflect" {
			if word == "Reflect" && declared["Reflect"] &&
				c29PrevNonSpace(code, start) >= 0 &&
				code[c29PrevNonSpace(code, start)] != '.' {
				continue // shadowed bare Reflect
			}
			if !r30Qualifier(code, start, declared) {
				continue
			}
			if isAlias && c29PrevNonSpace(code, start) >= 0 &&
				code[c29PrevNonSpace(code, start)] == '.' {
				continue
			}
			if member, open, ok := r30Accessor(code, j); ok &&
				(member == "apply" || member == "set") {
				if next, ok := r30ReflectCall(code, r30Start(code, start), open, member); ok {
					return next, true
				}
			}
			continue
		}
		if isAlias && strings.HasPrefix(alias.repl, "Reflect.") {
			if p := c29PrevNonSpace(code, start); p >= 0 && code[p] == '.' {
				continue
			}
			k := c29SkipSpace(code, j)
			if k < len(code) && code[k] == '(' {
				if next, ok := r30ReflectCall(code, start, k,
					strings.TrimPrefix(alias.repl, "Reflect.")); ok {
					return next, true
				}
			}
			continue
		}
		// eval/Function/setTimeout/setInterval, or an alias
		// of one, through .call/.apply.
		src := ""
		for _, s := range c29EvalSources {
			if word == s {
				src = s
			}
		}
		if isAlias {
			for _, s := range c29EvalSources {
				if alias.repl == s {
					src = s
				}
			}
		}
		if src == "" {
			continue
		}
		if isAlias && alias.repl == src {
			if p := c29PrevNonSpace(code, start); p >= 0 && code[p] == '.' {
				continue
			}
		} else {
			if declared[src] {
				// A qualified window.eval still names the
				// global unless the qualifier is shadowed;
				// r30Qualifier judges that. Bare is shadowed.
				if p := c29PrevNonSpace(code, start); p < 0 || code[p] != '.' {
					continue
				}
			}
			if !r30Qualifier(code, start, declared) {
				continue
			}
		}
		if member, open, ok := r30Accessor(code, j); ok &&
			(member == "call" || member == "apply") {
			if next, ok := r30EvalCall(code, r30Start(code, start), open, src, member); ok {
				return next, true
			}
		}
	}
	return code, false
}
