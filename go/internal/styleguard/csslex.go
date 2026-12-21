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
//
// An escape that decodes to punctuation or whitespace
// (\@, \(, \40, \20) is an identifier character, not
// syntax: it is emitted as a \x03<hex> marker so
// \@import and expression\( cannot pose as an at-rule
// or a function token, while cssRef decodes the marker
// back inside a captured reference (url(http\://...)
// still names that URL). Literal \x01-\x03 bytes in the
// source are marked the same way, so they cannot forge
// a string placeholder.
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
			out.WriteString(markEscaped(decoded))
			i = next
		case c == '\x01' || c == '\x02' || c == '\x03':
			out.WriteString(markByte(c))
			i++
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

// markByte encodes one byte as a \x03<hex> marker.
func markByte(c byte) string {
	const hex = "0123456789abcdef"
	return string([]byte{'\x03', hex[c>>4], hex[c&0xf]})
}

// markEscaped passes an escape's decoded text through
// when it is identifier characters, and marks it when
// it is a single punctuation/whitespace/control byte
// that must not act as CSS syntax.
func markEscaped(decoded string) string {
	if len(decoded) == 1 {
		c := decoded[0]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_') {
			return markByte(c)
		}
	}
	return decoded
}

// unmark decodes \x03<hex> markers in a captured raw
// reference back to the bytes they stand for.
func unmark(raw string) string {
	if !strings.Contains(raw, "\x03") {
		return raw
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\x03' && i+2 < len(raw) &&
			isHexDigit(raw[i+1]) && isHexDigit(raw[i+2]) {
			n, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
			if err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// cssRef resolves a captured reference: a placeholder
// index into literals, or the raw unquoted text with
// escape markers decoded.
func cssRef(literals []string, placeholder, raw string) string {
	if placeholder != "" {
		if n, err := strconv.Atoi(placeholder); err == nil &&
			n >= 0 && n < len(literals) {
			return literals[n]
		}
		return ""
	}
	return unmark(raw)
}

// importPreambleOK reports whether an @import at
// css[upto:] is in a position a browser honours: it must
// precede all other valid at-rules and style rules,
// ignoring @charset and empty @layer statements, and it
// cannot nest inside a block. CDO/CDC tokens around the
// preamble are ignored, as is an unknown at-rule (dropped
// for forward compatibility, it does not invalidate a
// following import); a known at-rule, a style-rule token
// or a block before the import does.
func importPreambleOK(css string, upto int) bool {
	i := 0
	if strings.HasPrefix(css[:upto], "\ufeff") {
		i += len("\ufeff")
	}
	for i < upto {
		if c := css[i]; c == ' ' || c == '\t' || c == '\n' ||
			c == '\f' || c == '\r' {
			i++
			continue
		}
		if strings.HasPrefix(css[i:upto], "<!--") {
			i += 4
			continue
		}
		if strings.HasPrefix(css[i:upto], "-->") {
			i += 3
			continue
		}
		if css[i] != '@' {
			return false
		}
		j := i + 1
		for j < upto && (css[j] >= 'a' && css[j] <= 'z' ||
			css[j] >= 'A' && css[j] <= 'Z' ||
			css[j] >= '0' && css[j] <= '9' ||
			css[j] == '-' || css[j] == '_' || css[j] >= 0x80) {
			j++
		}
		name := asciiLower(css[i+1 : j])
		switch name {
		case "charset", "layer", "import":
			// Statement form only: a block here is a
			// @layer block (or invalid charset/import),
			// which cannot interleave with imports.
			end, ok := scanStatement(css, j, upto)
			if !ok {
				return false
			}
			i = end
		case "namespace", "media", "supports", "font-face",
			"keyframes", "-webkit-keyframes", "-moz-keyframes",
			"page", "counter-style", "font-feature-values",
			"font-palette-values", "property", "container",
			"scope", "starting-style", "position-try",
			"view-transition", "document", "-moz-document",
			"viewport", "-ms-viewport":
			return false
		default:
			// Unknown at-rule: skip its statement or
			// balanced block; an import inside the
			// block is nested and invalid.
			end, ok := scanAtRule(css, j, upto)
			if !ok {
				return false
			}
			i = end
		}
	}
	return true
}

// scanStatement returns the index just past the ';'
// ending a statement at paren depth 0 before upto, or
// false when a block opens first or the statement runs
// into the import itself.
func scanStatement(css string, i, upto int) (int, bool) {
	depth := 0
	for ; i < upto; i++ {
		switch css[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '{':
			if depth == 0 {
				return 0, false
			}
		case ';':
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

// scanAtRule skips an unknown at-rule's statement or
// balanced block before upto.
func scanAtRule(css string, i, upto int) (int, bool) {
	depth := 0
	for ; i < upto; i++ {
		switch css[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ';':
			if depth == 0 {
				return i + 1, true
			}
		case '{':
			if depth == 0 {
				braces := 1
				for i++; i < upto && braces > 0; i++ {
					switch css[i] {
					case '{':
						braces++
					case '}':
						braces--
					}
				}
				return i, braces == 0
			}
		}
	}
	return 0, false
}

// isBadUnquotedURL reports whether the raw (lexed) text
// of an unquoted url() is a bad-url token: internal
// whitespace, a quote, a parenthesis or a control makes
// the declaration drop. Escape markers (\x03<hex>) stand
// for escaped characters and are not syntax.
func isBadUnquotedURL(raw string) bool {
	raw = strings.Trim(raw, " \t\n\f\r")
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\x03' && i+2 < len(raw) {
			i += 2
			continue
		}
		if c := raw[i]; c <= ' ' || c == 0x7f || c == '"' ||
			c == '\'' || c == '(' {
			return true
		}
	}
	return false
}
