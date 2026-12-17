package postmessageguard

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file is the JS lexer surface shared in shape with
// the sibling guards: comments are blanked, string and
// template literals become \x01<index>\x02 placeholders
// with decoded values in a table, regex literals are
// skipped, unicode whitespace is folded, unicode-escaped
// identifier characters are decoded, and bracket member
// access / optional chaining are normalised to dot form.
// Code quoted in comments or strings therefore neither
// flags nor hides a real call, and escape-spelled
// identifiers still match.
//
// Unlike the recursive sibling lexer, template literals
// are handled with an explicit frame stack in one linear
// pass: deeply nested templates (`${`${...}`}`) cannot
// make lexing quadratic or exponential, interpolated
// expressions are lexed as the real code they are, and
// template text stays inert. Unterminated literals are
// marked with a trailing NUL so a partial value can
// never pose as a complete 'message' or '*' argument.

var (
	bracketMemberRe = regexp.MustCompile("\\[\\s*\x01([0-9]+)\x02\\s*\\]")
	optionalChainRe = regexp.MustCompile(`\?\.\s*([A-Za-z_$\[])`)
	optionalCallRe  = regexp.MustCompile(`\?\.\(`)
	identRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	placeholderRe   = regexp.MustCompile(`\x01([0-9]+)\x02`)
	// literalConcatRe matches a whole literal-concatenation
	// expression: placeholder ('+' placeholder)*.
	literalConcatRe = regexp.MustCompile(`^\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*$`)
)

// lexFrame is one lexer context: template text, or code
// (interp marks a template interpolation, whose closing
// brace at depth zero returns to the template).
type lexFrame struct {
	template   bool
	interp     bool
	braceDepth int
	value      strings.Builder
}

func lexJS(src string) (string, []string) {
	var out strings.Builder
	var literals []string
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(literals)) + "\x02")
		literals = append(literals, value)
	}
	stack := []lexFrame{{}}
	prevSignificant := byte(0)
	// lastWord is the identifier immediately before the
	// cursor (kept across whitespace/comments), so a regex
	// after a keyword (return /re/) is not read as
	// division. wordAfterDot marks a property name, which
	// is never a keyword.
	// wordBuf holds at most the first bytes of the
	// current identifier (keywords are short); building
	// it with += per character would be quadratic on a
	// huge identifier.
	var wordBuf strings.Builder
	wordActive := false
	wordAfterDot := false
	lineStart := true // only whitespace since last newline
	noteIdent := func(s string) {
		if !wordActive {
			wordBuf.Reset()
			wordAfterDot = prevSignificant == '.'
			wordActive = true
		}
		if wordBuf.Len() < 16 {
			wordBuf.WriteString(s)
		}
		prevSignificant = 'a'
		lineStart = false
	}
	notePunct := func(c byte) {
		wordActive = false
		wordBuf.Reset()
		prevSignificant = c
		lineStart = false
	}
	for i := 0; i < len(src); {
		frame := &stack[len(stack)-1]
		c := src[i]
		if frame.template {
			switch {
			case c == '`':
				emitLiteral(frame.value.String())
				stack = stack[:len(stack)-1]
				notePunct('"')
				i++
			case c == '$' && i+1 < len(src) && src[i+1] == '{':
				emitLiteral(frame.value.String())
				frame.value.Reset()
				stack = append(stack, lexFrame{interp: true})
				notePunct('(')
				i += 2
			case c == '\\' && i+1 < len(src):
				decoded, next := decodeEscape(src, i)
				frame.value.WriteString(decoded)
				i = next
			default:
				frame.value.WriteByte(c)
				i++
			}
			continue
		}
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			wordActive = false
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			out.WriteByte(' ')
			wordActive = false
		case c == '<' && strings.HasPrefix(src[i:], "<!--"):
			// HTML-like comment: rest of the line.
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			wordActive = false
		case c == '-' && lineStart && strings.HasPrefix(src[i:], "-->"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			wordActive = false
		case c == '#' && i == 0 && strings.HasPrefix(src, "#!"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			wordActive = false
		case c == '\'' || c == '"':
			value, next := scanQuoted(src, i)
			emitLiteral(value)
			notePunct('"')
			i = next
		case c == '`':
			stack = append(stack, lexFrame{template: true})
			i++
		case c == '/' && regexAllowed(prevSignificant, wordBuf.String(), wordAfterDot):
			i = scanRegex(src, i)
			out.WriteString("0")
			notePunct('0')
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				if decoded == "_" || decoded == "$" ||
					len(decoded) == 1 && isASCIIAlnum(decoded[0]) {
					out.WriteString(decoded)
					noteIdent(decoded)
				} else {
					out.WriteByte(' ')
					notePunct(' ')
				}
				i = next
			} else {
				out.WriteByte(' ')
				notePunct(' ')
				i += 2
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(src[i:])
			if unicode.IsSpace(r) || r == '\ufeff' {
				out.WriteByte(' ')
				wordActive = false
				if r == '\u2028' || r == '\u2029' {
					lineStart = true
				}
			} else {
				out.WriteString(src[i : i+size])
				noteIdent(src[i : i+size])
			}
			i += size
		case c == '{':
			if frame.interp {
				frame.braceDepth++
			}
			out.WriteByte(c)
			notePunct(c)
			i++
		case c == '}' && frame.interp && frame.braceDepth == 0:
			stack = stack[:len(stack)-1]
			out.WriteByte(' ')
			notePunct('"')
			i++
		case c == '}':
			if frame.interp && frame.braceDepth > 0 {
				frame.braceDepth--
			}
			out.WriteByte(c)
			notePunct(c)
			i++
		case isIdentByte(c):
			out.WriteByte(c)
			noteIdent(src[i : i+1])
			i++
		default:
			out.WriteByte(c)
			if c == '\n' {
				lineStart = true
				wordActive = false
			} else if isHTMLSpace(c) || c == '\v' {
				wordActive = false
				// lineStart survives indentation.
			} else {
				notePunct(c)
			}
			i++
		}
	}
	// Unterminated template literals: emit each open
	// chunk marked, outermost first, so no partial value
	// poses as a complete literal.
	for idx := range stack {
		if stack[idx].template {
			emitLiteral(stack[idx].value.String() + "\x00")
		}
	}
	code := out.String()
	if strings.Contains(code, "?.") {
		code = optionalCallRe.ReplaceAllString(code, "(")
		code = optionalChainRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := optionalChainRe.FindStringSubmatch(m)
			if sub[1] == "[" {
				return "["
			}
			return "." + sub[1]
		})
	}
	if strings.Contains(code, "[") {
		code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := bracketMemberRe.FindStringSubmatch(m)
			value := literalValue(literals, sub[1])
			if !identRe.MatchString(value) {
				return m
			}
			return "." + value
		})
	}
	return code, literals
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

func regexAllowed(prev byte, lastWord string, wordAfterDot bool) bool {
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';',
		'+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	if wordAfterDot {
		return false
	}
	switch lastWord {
	case "return", "typeof", "case", "in", "of", "new",
		"delete", "void", "instanceof", "yield", "await",
		"do", "else":
		return true
	}
	return false
}

// scanRegex returns the index just past a regex literal
// starting at src[i] ('/'), honouring escapes and classes.
func scanRegex(src string, i int) int {
	inClass := false
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			if j+1 < len(src) && src[j+1] == '\n' {
				return j
			}
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				return j + 1
			}
		case '\n':
			return j
		}
	}
	return len(src)
}

// scanQuoted decodes a single/double-quoted literal. An
// unterminated literal is marked with a trailing NUL so
// it can never pose as a valid literal argument.
func scanQuoted(src string, i int) (string, int) {
	quote := src[i]
	var value strings.Builder
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == quote {
			return value.String(), j + 1
		}
		if c == '\n' || c == '\r' {
			return value.String() + "\x00", j
		}
		if c == '\\' && j+1 < len(src) {
			decoded, next := decodeEscape(src, j)
			value.WriteString(decoded)
			j = next
			continue
		}
		value.WriteByte(c)
		j++
	}
	return value.String() + "\x00", j
}

func decodeEscape(src string, i int) (string, int) {
	// src[i] is the backslash.
	c := src[i+1]
	switch c {
	case 'n':
		return "\n", i + 2
	case 't':
		return "\t", i + 2
	case 'r':
		return "\r", i + 2
	case 'b':
		return "\b", i + 2
	case 'f':
		return "\f", i + 2
	case 'v':
		return "\v", i + 2
	case '\n':
		return "", i + 2
	case '\r':
		if i+2 < len(src) && src[i+2] == '\n' {
			return "", i + 3
		}
		return "", i + 2
	case 'x':
		if i+3 < len(src) {
			if n, err := strconv.ParseInt(src[i+2:i+4], 16, 32); err == nil {
				return string(rune(n)), i + 4
			}
		}
		return "\x00", i + 2
	case 'u':
		if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
			return decoded, next
		}
		return "\x00", i + 2
	}
	if c >= '0' && c <= '7' {
		// Legacy octal escape (sloppy-mode strings):
		// '\52' is '*'. At most three digits, and only
		// two when the first digit exceeds 3.
		limit := 3
		if c > '3' {
			limit = 2
		}
		n := 0
		j := i + 1
		for j < len(src) && j < i+1+limit &&
			src[j] >= '0' && src[j] <= '7' {
			n = n*8 + int(src[j]-'0')
			j++
		}
		return string(rune(n)), j
	}
	return string(c), i + 2
}

// decodeUnicodeEscape decodes a \uXXXX or \u{...} escape
// at src[i] (the backslash). The braced form scans at
// most six hex digits: a body of unterminated \u{ escapes
// must not make each one scan to the end of the input.
func decodeUnicodeEscape(src string, i int) (string, int, bool) {
	if i+2 < len(src) && src[i+2] == '{' {
		j := i + 3
		n := 0
		digits := 0
		for j < len(src) && digits < 6 && isHexDigit(src[j]) {
			n = n*16 + hexValue(src[j])
			j++
			digits++
		}
		if digits == 0 || j >= len(src) || src[j] != '}' || n > 0x10FFFF {
			return "", i, false
		}
		return string(rune(n)), j + 1, true
	}
	if i+5 < len(src) {
		if n, err := strconv.ParseInt(src[i+2:i+6], 16, 32); err == nil {
			return string(rune(n)), i + 6, true
		}
	}
	return "", i, false
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}

// literalValue resolves a placeholder index capture.
func literalValue(literals []string, idx string) string {
	n, err := strconv.Atoi(idx)
	if err != nil || n < 0 || n >= len(literals) {
		return ""
	}
	return literals[n]
}

// literalConcatValue resolves a literal-concatenation
// expression (placeholder ('+' placeholder)*, optionally
// parenthesised) to its string value.
func literalConcatValue(expr string, literals []string) (string, bool) {
	expr = strings.TrimSpace(expr)
	for len(expr) >= 2 && expr[0] == '(' && expr[len(expr)-1] == ')' &&
		wrapsWhole(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	// Fast path: a single placeholder, the common case.
	if len(expr) >= 3 && expr[0] == '\x01' &&
		expr[len(expr)-1] == '\x02' &&
		!strings.ContainsAny(expr[1:len(expr)-1], "\x01\x02+") {
		return literalValue(literals, expr[1:len(expr)-1]), true
	}
	if !literalConcatRe.MatchString(expr) {
		return "", false
	}
	var value strings.Builder
	for _, m := range placeholderRe.FindAllStringSubmatch(expr, -1) {
		value.WriteString(literalValue(literals, m[1]))
	}
	return value.String(), true
}

// wrapsWhole reports whether the '(' at expr[0] matches
// the final ')' of expr.
func wrapsWhole(expr string) bool {
	depth := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i == len(expr)-1
			}
		}
	}
	return false
}
