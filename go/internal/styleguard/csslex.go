package styleguard

import (
	"strconv"
	"strings"
)

// lexCSS blanks CSS comments, replaces string literals
// with \x01<index>\x02 placeholders (decoded values
// returned, CSS escapes resolved), and decodes CSS
// escapes in identifiers and unquoted urls, so
// @\69 mport and expr\65 ssion( match their plain forms
// while shapes quoted inside a string or comment stay
// inert. An unterminated string is marked with a NUL so
// it can never pose as a valid reference.
func lexCSS(src string) (string, []string) {
	var out strings.Builder
	var literals []string
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			out.WriteByte(' ')
		case c == '"' || c == '\'':
			value, next := scanCSSString(src, i)
			out.WriteString("\x01" + strconv.Itoa(len(literals)) + "\x02")
			literals = append(literals, value)
			i = next
		case c == '\\':
			decoded, next := decodeCSSEscape(src, i)
			out.WriteString(decoded)
			i = next
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String(), literals
}

func scanCSSString(src string, i int) (string, int) {
	quote := src[i]
	var value strings.Builder
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == quote {
			return value.String(), j + 1
		}
		if c == '\n' || c == '\r' || c == '\f' {
			return value.String() + "\x00", j
		}
		if c == '\\' {
			if j+1 < len(src) && (src[j+1] == '\n' || src[j+1] == '\f') {
				j += 2 // line continuation
				continue
			}
			if j+2 < len(src) && src[j+1] == '\r' && src[j+2] == '\n' {
				j += 3
				continue
			}
			decoded, next := decodeCSSEscape(src, j)
			value.WriteString(decoded)
			j = next
			continue
		}
		value.WriteByte(c)
		j++
	}
	return value.String() + "\x00", j
}

// decodeCSSEscape decodes one escape at src[i] (the
// backslash): 1-6 hex digits plus one optional whitespace
// terminator, or a single escaped character. A backslash
// before a newline or at EOF is not an escape.
func decodeCSSEscape(src string, i int) (string, int) {
	if i+1 >= len(src) {
		return "\x00", i + 1
	}
	c := src[i+1]
	if c == '\n' || c == '\r' || c == '\f' {
		return " ", i + 1
	}
	if isHexDigit(c) {
		j := i + 1
		for j < len(src) && j < i+7 && isHexDigit(src[j]) {
			j++
		}
		n, err := strconv.ParseInt(src[i+1:j], 16, 32)
		if j < len(src) && (src[j] == ' ' || src[j] == '\t' ||
			src[j] == '\n' || src[j] == '\f') {
			j++
		} else if j+1 < len(src) && src[j] == '\r' && src[j+1] == '\n' {
			j += 2
		} else if j < len(src) && src[j] == '\r' {
			j++
		}
		if err != nil || n == 0 || n > 0x10FFFF {
			return "\ufffd", j
		}
		return string(rune(n)), j
	}
	return string(c), i + 2
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

// cssRef resolves a captured reference: a placeholder
// index into literals, or the raw unquoted text.
func cssRef(literals []string, placeholder, raw string) string {
	if placeholder != "" {
		if n, err := strconv.Atoi(placeholder); err == nil &&
			n >= 0 && n < len(literals) {
			return literals[n]
		}
		return ""
	}
	return raw
}
