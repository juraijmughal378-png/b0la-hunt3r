package domsink

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hardening wave 12 JS surface, shared in shape with the
// other JS guards: only executable code is scanned,
// comments are blanked, string/template literals become
// placeholders (interpolated expressions lexed in place),
// regex literals are skipped, unicode whitespace folded,
// unicode-escaped identifiers decoded, and bracket member
// access / optional chaining normalised to dot form.

var (
	bracketMemberRe = regexp.MustCompile("\\[\\s*\x01([0-9]+)\x02\\s*\\]")
	bracketConcatRe = regexp.MustCompile("\\[\\s*\x01([0-9]+)\x02((?:\\s*\\+\\s*\x01[0-9]+\x02)+)\\s*\\]")
	literalIndexRe  = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalChainRe = regexp.MustCompile(`\?\.\s*([A-Za-z_$\[])`)
	optionalCallRe  = regexp.MustCompile(`\?\.\(`)
	identRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

func executableScriptType(typ string) bool {
	typ = strings.ToLower(strings.TrimSpace(typ))
	if i := strings.Index(typ, ";"); i >= 0 {
		typ = strings.TrimSpace(typ[:i])
	}
	switch typ {
	case "", "module", "text/javascript", "application/javascript",
		"text/ecmascript", "application/ecmascript", "text/jscript":
		return true
	}
	return false
}

// lexJS blanks comments, replaces literals with
// \x01<index>\x02 placeholders (decoded values returned),
// skips regex literals, folds unicode whitespace, decodes
// unicode-escaped identifier characters, and normalises
// bracket member access and optional chaining to dot form.
func lexJS(src string) (string, []string) {
	var out strings.Builder
	var literals []string
	lexInto(src, &out, &literals)
	code := out.String()
	code = optionalCallRe.ReplaceAllString(code, "(")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	code = bracketConcatRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketConcatRe.FindStringSubmatch(m)
		joined := literalValue(literals, sub[1])
		for _, idx := range literalIndexRe.FindAllStringSubmatch(sub[2], -1) {
			joined += literalValue(literals, idx[1])
		}
		if !identRe.MatchString(joined) {
			return m
		}
		return "." + joined
	})
	code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketMemberRe.FindStringSubmatch(m)
		n, err := strconv.Atoi(sub[1])
		if err != nil || n < 0 || n >= len(literals) || !identRe.MatchString(literals[n]) {
			return m
		}
		return "." + literals[n]
	})
	return code, literals
}

var regexKeywords = map[string]bool{
	"return": true, "typeof": true, "case": true,
	"delete": true, "void": true, "in": true,
	"instanceof": true, "new": true, "throw": true,
	"else": true, "do": true, "yield": true, "await": true,
}

func lexInto(src string, out *strings.Builder, literals *[]string) {
	prevSignificant := byte(0)
	prevWord := ""
	wordBefore := byte(0) // significant byte before prevWord
	lineStart := true     // only whitespace since last newline
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
		*literals = append(*literals, value)
		prevSignificant = '"'
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case strings.HasPrefix(src[i:], "<!--") ||
			lineStart && strings.HasPrefix(src[i:], "-->"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			prevWord = ""
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			out.WriteByte(' ')
		case c == '\'' || c == '"':
			value, next := scanQuoted(src, i)
			emitLiteral(value)
			i = next
			lineStart = false
		case c == '`':
			i = scanTemplate(src, i, out, literals, emitLiteral)
			prevSignificant = '"'
			lineStart = false
		case c == '/' && prevSignificant >= 'a' && prevSignificant <= 'z' &&
			regexKeywords[prevWord] && wordBefore != '.':
			i = scanRegex(src, i)
			out.WriteString("0")
			prevSignificant = '0'
			prevWord = ""
			lineStart = false
		case c == '/' && regexAllowed(prevSignificant) &&
			!(i >= 2 && (src[i-1] == '+' && src[i-2] == '+' ||
				src[i-1] == '-' && src[i-2] == '-')):
			i = scanRegex(src, i)
			out.WriteString("0")
			prevSignificant = '0'
			lineStart = false
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			lineStart = false
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				if decoded == "_" || decoded == "$" ||
					len(decoded) == 1 && isASCIIAlnum(decoded[0]) {
					out.WriteString(decoded)
					prevSignificant = 'a'
				} else {
					out.WriteByte(' ')
				}
				i = next
			} else {
				out.WriteByte(' ')
				i += 2
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(src[i:])
			if unicode.IsSpace(r) || r == '\ufeff' {
				out.WriteByte(' ')
			} else {
				out.WriteString(src[i : i+size])
				prevSignificant = 'a'
				lineStart = false
			}
			i += size
		default:
			out.WriteByte(c)
			if isASCIIAlnum(c) || c == '_' || c == '$' {
				if prevWord == "" {
					wordBefore = prevSignificant
				}
				prevWord += string(c)
			} else if !isHTMLSpace(c) && c != '\v' {
				prevWord = ""
			}
			if !isHTMLSpace(c) && c != '\v' {
				prevSignificant = c
			}
			if c == '\n' || c == '\r' {
				lineStart = true
			} else if !isHTMLSpace(c) && c != '\v' {
				lineStart = false
			}
			i++
		}
	}
}

func regexAllowed(prev byte) bool {
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';',
		'+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	return false
}

func scanRegex(src string, i int) int {
	inClass := false
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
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

// scanQuoted decodes a single/double-quoted literal.
func scanQuoted(src string, i int) (string, int) {
	quote := src[i]
	var value strings.Builder
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == quote {
			return value.String(), j + 1
		}
		if c == '\n' {
			// Unterminated literal: mark it so it can
			// never pose as a valid literal argument.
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

// scanTemplate handles a template literal: a plain one
// becomes one placeholder; interpolated expressions are
// real code and are lexed in place between placeholders.
func scanTemplate(src string, i int, out *strings.Builder,
	literals *[]string, emitLiteral func(string)) int {
	var value strings.Builder
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == '`' {
			emitLiteral(value.String())
			return j + 1
		}
		if c == '$' && j+1 < len(src) && src[j+1] == '{' {
			emitLiteral(value.String())
			value.Reset()
			end := matchingBrace(src, j+1)
			lexInto(src[j+2:end], out, literals)
			out.WriteByte(' ')
			j = end + 1
			continue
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
	emitLiteral(value.String() + "\x00")
	return j
}

// matchingBrace returns the index of the } matching the {
// at src[open], honouring nested braces and literals.
func matchingBrace(src string, open int) int {
	depth := 0
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '\'', '"':
			_, next := scanQuoted(src, i)
			i = next - 1
		case '`':
			i = skipTemplate(src, i) - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(src)
}

func decodeEscape(src string, i int) (string, int) {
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
	case '0':
		return "\x00", i + 2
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
	case 'u':
		if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
			return decoded, next
		}
	}
	return string(c), i + 2
}

func decodeUnicodeEscape(src string, i int) (string, int, bool) {
	// src[i] is the backslash, src[i+1] is 'u'.
	if i+2 < len(src) && src[i+2] == '{' {
		end := strings.IndexByte(src[i:], '}')
		if end > 3 {
			if n, err := strconv.ParseInt(src[i+3:i+end], 16, 32); err == nil &&
				n >= 0 && n <= 0x10FFFF {
				return string(rune(n)), i + end + 1, true
			}
		}
		return "", i, false
	}
	if i+5 < len(src) {
		if n, err := strconv.ParseInt(src[i+2:i+6], 16, 32); err == nil {
			return string(rune(n)), i + 6, true
		}
	}
	return "", i, false
}

// literalValue resolves a placeholder index capture.
func literalValue(literals []string, idx string) string {
	n, err := strconv.Atoi(idx)
	if err != nil || n < 0 || n >= len(literals) {
		return ""
	}
	return literals[n]
}

// skipTemplate returns the index just past the template
// literal starting at src[i], iteratively: nested
// templates/interpolations use an explicit stack, so
// deeply nested literals cannot blow up lexing time.
func skipTemplate(src string, i int) int {
	type frame struct {
		template bool
		depth    int
	}
	stack := []frame{{template: true}}
	i++
	for i < len(src) && len(stack) > 0 {
		top := &stack[len(stack)-1]
		c := src[i]
		if top.template {
			switch {
			case c == '\\':
				i += 2
			case c == '`':
				stack = stack[:len(stack)-1]
				i++
			case c == '$' && i+1 < len(src) && src[i+1] == '{':
				stack = append(stack, frame{depth: 1})
				i += 2
			default:
				i++
			}
			continue
		}
		switch c {
		case '\'', '"':
			_, next := scanQuoted(src, i)
			i = next
		case '`':
			stack = append(stack, frame{template: true})
			i++
		case '{':
			top.depth++
			i++
		case '}':
			top.depth--
			i++
			if top.depth == 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			i++
		}
	}
	return i
}
