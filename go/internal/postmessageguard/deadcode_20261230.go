package postmessageguard

import "strings"

// Lane AX wave7 (2026-12-30): an origin check inside dead
// code never runs, so it must not quiet a listener.
// stripDeadCode20261230 blanks, in lexed code, the
// consequent of a constant-false if/while and the rest of
// a block after an unconditional return/throw. Only
// hasOriginCheck consumes the stripped view: dead
// listeners/sends keep flagging (the safe direction),
// while a dead check no longer earns the quiet verdict.
// An else branch, and code after the dead block, stay
// live. Bounded: one scan, bracket matching by depth.
//
// Lane BE wave8 residuals: the RHS of false && (short
// circuit), the else of a constant-true if, and a
// provably never-called nested function (its name is
// never referenced again in the snippet; a top-level
// named function is kept, since another script or an
// inline handler could still call it and hasOriginCheck
// sees one snippet at a time).
func stripDeadCode20261230(code string) string {
	if !strings.Contains(code, "false") &&
		!strings.Contains(code, "return") &&
		!strings.Contains(code, "throw") &&
		!strings.Contains(code, "if") &&
		!strings.Contains(code, "function") &&
		!strings.Contains(code, "=>") &&
		!strings.Contains(code, "while") {
		return code
	}
	var spans [][2]int
	depth := 0 // brace depth at the cursor
	for i := 0; i < len(code); {
		c := code[i]
		if c == '{' {
			depth++
			i++
			continue
		}
		if c == '}' {
			if depth > 0 {
				depth--
			}
			i++
			continue
		}
		if c == '(' {
			if end, ok := parenFalseAndEnd(code, i); ok {
				spans = append(spans, [2]int{i, end})
				i = end
				continue
			}
			i++
			continue
		}
		if !isIdentByte(c) || (c >= '0' && c <= '9') {
			i++
			continue
		}
		j := i
		for j < len(code) && isIdentByte(code[j]) {
			j++
		}
		word := code[i:j]
		// A member name (x.return) or glued identifier is
		// not the keyword.
		if i > 0 && (code[i-1] == '.' || isIdentByte(code[i-1])) {
			i = j
			continue
		}
		switch word {
		case "if":
			if end, ok := deadBranchEnd(code, j); ok {
				spans = append(spans, [2]int{i, end})
				i = end
				continue
			}
			if span, resume, ok := trueElseSpan(code, j); ok {
				spans = append(spans, span)
				i = resume // consequent stays live: scan it
				continue
			}
		case "while":
			if end, ok := deadBranchEnd(code, j); ok {
				spans = append(spans, [2]int{i, end})
				i = end
				continue
			}
		case "false":
			if end, ok := falseAndEnd(code, i, j); ok {
				spans = append(spans, [2]int{i, end})
				i = end
				continue
			}
		case "true":
			if start, end, ok := notTrueAndSpan(code, i, j); ok {
				spans = append(spans, [2]int{start, end})
				i = end
				continue
			}
		case "function":
			if end, ok := neverCalledFunctionEnd(code, i, j, depth); ok {
				spans = append(spans, [2]int{i, end})
				i = end
				continue
			}
		case "var", "let", "const":
			if end, ok := assignedNeverCalledEnd(code, j, depth); ok {
				spans = append(spans, [2]int{i, end})
				i = end
				continue
			}
		case "return", "throw":
			if end, ok := deadAfterJump(code, i, j, depth); ok {
				spans = append(spans, [2]int{j, end})
				i = end
				continue
			}
		}
		i = j
	}
	if len(spans) == 0 {
		return code
	}
	buf := []byte(code)
	for _, s := range spans {
		for k := s[0]; k < s[1] && k < len(buf); k++ {
			if buf[k] != '\n' {
				buf[k] = ' '
			}
		}
	}
	return string(buf)
}

// deadBranchEnd: code[j:] follows an if/while keyword. If
// the parenthesised condition is constant-false, it
// returns the end of the consequent statement (an else
// branch stays live and is not included).
func deadBranchEnd(code string, j int) (int, bool) {
	k := skipCodeSpace(code, j)
	if k >= len(code) || code[k] != '(' {
		return 0, false
	}
	close := matchBracket(code, k)
	if close < 0 || !constantFalse(code[k+1:close]) {
		return 0, false
	}
	return statementEnd(code, close+1), true
}

func constantFalse(cond string) bool {
	var b strings.Builder
	for i := 0; i < len(cond); i++ {
		if !isCodeSpace(cond[i]) {
			b.WriteByte(cond[i])
		}
	}
	switch b.String() {
	case "false", "0", "!true", "!!false", "(false)", "(!true)":
		return true
	}
	return false
}

func constantTrue(cond string) bool {
	var b strings.Builder
	for i := 0; i < len(cond); i++ {
		if !isCodeSpace(cond[i]) {
			b.WriteByte(cond[i])
		}
	}
	switch b.String() {
	case "true", "1", "!false", "!!true", "(true)", "(!false)":
		return true
	}
	return false
}

// trueElseSpan: code[j:] follows an if keyword. If the
// condition is constant-true, the else branch never runs:
// returns its span and where to resume scanning (the live
// consequent).
func trueElseSpan(code string, j int) ([2]int, int, bool) {
	k := skipCodeSpace(code, j)
	if k >= len(code) || code[k] != '(' {
		return [2]int{}, 0, false
	}
	close := matchBracket(code, k)
	if close < 0 || !constantTrue(code[k+1:close]) {
		return [2]int{}, 0, false
	}
	end := statementEnd(code, close+1)
	elseAt := skipCodeSpace(code, end)
	if w, m := readWord(code, elseAt); w == "else" {
		return [2]int{elseAt, statementEnd(code, m)}, close + 1, true
	}
	return [2]int{}, 0, false
}

// prevNonSpace returns the index of the last non-space
// byte before i, or -1.
func prevNonSpace(code string, i int) int {
	for i--; i >= 0; i-- {
		if !isCodeSpace(code[i]) {
			return i
		}
	}
	return -1
}

// operandStartBefore reports whether an operand starting
// at i begins a fresh && operand, rather than being a
// subexpression of a tighter operator (a + false && x and
// a == false && x can still evaluate x; !false && x is
// live). Only unambiguous contexts qualify.
func operandStartBefore(code string, i int) bool {
	p := prevNonSpace(code, i)
	if p < 0 {
		return true
	}
	switch code[p] {
	case '(', '[', '{', ';', ',', '?', ':':
		return true
	case '=':
		// Assignment (also +=, => handled below), not
		// ==, <=, >= or !=.
		return p == 0 || (code[p-1] != '=' && code[p-1] != '<' &&
			code[p-1] != '>' && code[p-1] != '!')
	case '&', '|':
		return p > 0 && code[p-1] == code[p] // && or ||
	case '>':
		return p > 0 && code[p-1] == '=' // =>
	}
	if isIdentByte(code[p]) {
		start := p
		for start > 0 && isIdentByte(code[start-1]) {
			start--
		}
		switch code[start : p+1] {
		case "return", "case", "else", "do":
			return true
		}
	}
	return false
}

// andRHSDeadEnd: code[j:] follows a constant-false &&
// operand. If && follows, the RHS never evaluates:
// returns the end of that dead RHS expression, stopping
// before a top-level terminator or a looser operator
// (||, ??, ternary ?/:) whose other side stays live.
func andRHSDeadEnd(code string, j int) (int, bool) {
	k := skipCodeSpace(code, j)
	if k+1 >= len(code) || code[k] != '&' || code[k+1] != '&' ||
		(k+2 < len(code) && code[k+2] == '=') {
		return 0, false
	}
	depth := 0
	for i := k + 2; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i, true
			}
			depth--
		case ';', ',', ':':
			if depth == 0 {
				return i, true
			}
		case '|':
			if depth == 0 && i+1 < len(code) && code[i+1] == '|' {
				return i, true
			}
		case '?':
			if depth == 0 && i+1 < len(code) &&
				(code[i+1] == '?' ||
					(code[i+1] != '.' && code[i+1] != ':')) {
				return i, true
			}
		}
	}
	return len(code), true
}

func falseAndEnd(code string, i, j int) (int, bool) {
	if !operandStartBefore(code, i) {
		return 0, false
	}
	return andRHSDeadEnd(code, j)
}

// notTrueAndSpan handles !true && x (dead) while leaving
// !!true && x and a != true && x live.
func notTrueAndSpan(code string, i, j int) (int, int, bool) {
	p := prevNonSpace(code, i)
	if p < 0 || code[p] != '!' || !operandStartBefore(code, p) {
		return 0, 0, false
	}
	end, ok := andRHSDeadEnd(code, j)
	return p, end, ok
}

// parenFalseAndEnd handles (false) && x at the '('.
func parenFalseAndEnd(code string, i int) (int, bool) {
	// Cheap peek before bracket matching: the first word
	// inside must spell a constant-false form.
	k := skipCodeSpace(code, i+1)
	if k < len(code) && code[k] == '!' {
		k = skipCodeSpace(code, k+1)
	}
	if w, _ := readWord(code, k); w != "false" && w != "true" {
		return 0, false
	}
	if !operandStartBefore(code, i) {
		return 0, false
	}
	close := matchBracket(code, i)
	if close < 0 || !constantFalse(code[i+1:close]) {
		return 0, false
	}
	return andRHSDeadEnd(code, close+1)
}

// parseFunctionBody parses [ * ] [ name ] ( params )
// { body } after a function keyword, returning the name
// (possibly empty) and the index just past the body.
func parseFunctionBody(code string, j int) (string, int, bool) {
	k := skipCodeSpace(code, j)
	if k < len(code) && code[k] == '*' {
		k = skipCodeSpace(code, k+1)
	}
	name, m := readWord(code, k)
	k = skipCodeSpace(code, m)
	if k >= len(code) || code[k] != '(' {
		return "", 0, false
	}
	close := matchBracket(code, k)
	if close < 0 {
		return "", 0, false
	}
	k = skipCodeSpace(code, close+1)
	if k >= len(code) || code[k] != '{' {
		return "", 0, false
	}
	if close = matchBracket(code, k); close < 0 {
		return "", 0, false
	}
	return name, close + 1, true
}

// neverCalledFunctionEnd judges a function that provably
// never runs in this snippet: a nested (depth >= 1) named
// declaration whose name occurs nowhere else, or an
// uninvoked parenthesised function expression in
// statement position. Top-level named functions are kept:
// another script or inline handler could call them. Any
// eval in the snippet also keeps everything.
func neverCalledFunctionEnd(code string, i, j, depth int) (int, bool) {
	name, end, ok := parseFunctionBody(code, j)
	if !ok || strings.Contains(code, "eval") {
		return 0, false
	}
	if name != "" {
		// Declaration position only: a named function
		// expression passed to a caller or stored as a
		// method can run though its name is unreferenced.
		if depth >= 1 && strings.Count(code, name) == 1 &&
			declarationPosition(code, i) {
			return end, true
		}
		return 0, false
	}
	// (function (...) { ... }) as a bare statement, not
	// invoked, assigned or member-accessed afterwards.
	p := prevNonSpace(code, i)
	if p < 0 || code[p] != '(' {
		return 0, false
	}
	if q := prevNonSpace(code, p); q >= 0 &&
		code[q] != '{' && code[q] != ';' && code[q] != '}' {
		return 0, false
	}
	k := skipCodeSpace(code, end)
	if k >= len(code) || code[k] != ')' {
		return 0, false
	}
	k = skipCodeSpace(code, k+1)
	if k >= len(code) || code[k] == ';' || code[k] == ',' ||
		code[k] == '}' {
		return end, true
	}
	return 0, false
}

// declarationPosition reports whether a function keyword
// at i starts a declaration statement (after a block
// opener, semicolon, else/do, a control head, or
// an async in one of those positions) rather than a
// function expression handed to someone else.
func declarationPosition(code string, i int) bool {
	p := prevNonSpace(code, i)
	if p < 0 {
		return true
	}
	switch code[p] {
	case '{', ';', '}', ')':
		// Not ':': that is an object method value far
		// more often than a labelled declaration.
		return true
	}
	if isIdentByte(code[p]) {
		start := p
		for start > 0 && isIdentByte(code[start-1]) {
			start--
		}
		switch code[start : p+1] {
		case "else", "do":
			return true
		case "async":
			return declarationPosition(code, start)
		}
	}
	return false
}

// assignedNeverCalledEnd judges const/let/var name =
// <arrow or function expression with a block body> nested
// in a block, where name occurs nowhere else in the
// snippet, so nothing can call it.
func assignedNeverCalledEnd(code string, j, depth int) (int, bool) {
	if depth < 1 || strings.Contains(code, "eval") {
		return 0, false
	}
	name, m := readWord(code, skipCodeSpace(code, j))
	if name == "" || strings.Count(code, name) != 1 {
		return 0, false
	}
	k := skipCodeSpace(code, m)
	if k >= len(code) || code[k] != '=' ||
		(k+1 < len(code) && (code[k+1] == '=' || code[k+1] == '>')) {
		return 0, false
	}
	k = skipCodeSpace(code, k+1)
	if w, m := readWord(code, k); w == "async" {
		k = skipCodeSpace(code, m)
	}
	if w, m := readWord(code, k); w == "function" {
		_, end, ok := parseFunctionBody(code, m)
		return end, ok
	}
	// Arrow: ( params ) => { body } or ident => { body }.
	if k < len(code) && code[k] == '(' {
		close := matchBracket(code, k)
		if close < 0 {
			return 0, false
		}
		k = close + 1
	} else if _, m := readWord(code, k); m > k {
		k = m
	} else {
		return 0, false
	}
	k = skipCodeSpace(code, k)
	if k+1 >= len(code) || code[k] != '=' || code[k+1] != '>' {
		return 0, false
	}
	k = skipCodeSpace(code, k+2)
	if k >= len(code) || code[k] != '{' {
		return 0, false
	}
	close := matchBracket(code, k)
	if close < 0 {
		return 0, false
	}
	return close + 1, true
}

// deadAfterJump: an unconditional return/throw (preceded
// by '{', ';', '}' or the start) makes the rest of its
// enclosing block unreachable. Returns the end of that
// dead span (the block's closing brace, exclusive).
func deadAfterJump(code string, start, j, depth int) (int, bool) {
	p := start
	for p > 0 && isCodeSpace(code[p-1]) {
		p--
	}
	if p > 0 && code[p-1] != '{' && code[p-1] != ';' && code[p-1] != '}' {
		return 0, false // conditional jump: following code lives
	}
	// Statement end: ';' at zero relative depth, the
	// enclosing '}', or ASI (a newline right after return
	// ends it with no argument).
	end := j
	paren, bracket, brace := 0, 0, 0
	for end < len(code) {
		c := code[end]
		switch c {
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '{':
			brace++
		case '}':
			if brace == 0 && paren == 0 && bracket == 0 {
				return end, true // nothing dead after it
			}
			brace--
		case ';':
			if paren == 0 && bracket == 0 && brace == 0 {
				end++
				goto deadSpan
			}
		case '\n':
			if paren == 0 && bracket == 0 && brace == 0 &&
				code[start:j] == "return" &&
				strings.TrimSpace(code[j:end]) == "" {
				end++
				goto deadSpan
			}
		}
		end++
	}
deadSpan:
	// Blank until the brace closing the enclosing block.
	d := depth
	for end < len(code) {
		switch code[end] {
		case '{':
			d++
		case '}':
			if d == depth {
				return end, true
			}
			d--
		}
		end++
	}
	return end, true
}

// statementEnd returns the index just past the statement
// starting at or after i: a block, an if/while/for with
// its nested statement (and else), or a simple statement
// ending at a top-level ';' or the enclosing '}'.
func statementEnd(code string, i int) int {
	i = skipCodeSpace(code, i)
	if i >= len(code) {
		return i
	}
	if code[i] == '{' {
		if close := matchBracket(code, i); close >= 0 {
			return close + 1
		}
		return len(code)
	}
	if word, j := readWord(code, i); word == "if" ||
		word == "while" || word == "for" {
		k := skipCodeSpace(code, j)
		if k < len(code) && code[k] == '(' {
			if close := matchBracket(code, k); close >= 0 {
				end := statementEnd(code, close+1)
				if word == "if" {
					if w, m := readWord(code, skipCodeSpace(code, end)); w == "else" {
						return statementEnd(code, m)
					}
				}
				return end
			}
		}
	}
	paren, bracket, brace := 0, 0, 0
	for i < len(code) {
		switch code[i] {
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '{':
			brace++
		case '}':
			if brace == 0 && paren == 0 && bracket == 0 {
				return i
			}
			brace--
		case ';':
			if paren == 0 && bracket == 0 && brace == 0 {
				return i + 1
			}
		}
		i++
	}
	return i
}

// matchBracket returns the closing bracket matching the
// opener at i, or -1. Lexed literals are placeholders, so
// no bracket hides inside a string.
func matchBracket(code string, i int) int {
	open, close := code[i], byte(0)
	switch open {
	case '(':
		close = ')'
	case '[':
		close = ']'
	case '{':
		close = '}'
	default:
		return -1
	}
	depth := 0
	for ; i < len(code); i++ {
		switch code[i] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func skipCodeSpace(code string, i int) int {
	for i < len(code) && isCodeSpace(code[i]) {
		i++
	}
	return i
}

func readWord(code string, i int) (string, int) {
	j := i
	for j < len(code) && isIdentByte(code[j]) {
		j++
	}
	return code[i:j], j
}
