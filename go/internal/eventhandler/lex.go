package eventhandler

import (
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file is the hardening-wave JS surface shared in
// shape with the other JS guards: only executable code is
// scanned (script elements with a JS type and no src, plus
// inline event-handler attributes; a body that is not HTML
// is one script), comments are blanked, string/template
// literals become placeholders with decoded values in a
// table, regex literals are skipped, unicode whitespace is
// folded, and bracket member access / optional chaining
// are normalised to dot form. Code quoted in comments,
// strings or prose therefore neither flags nor hides a
// real call, and escape-spelled identifiers still match.

var (
	bracketMemberRe = regexp.MustCompile("\\[\\s*\x01([0-9]+)\x02\\s*\\]")
	bracketConcatRe = regexp.MustCompile(
		"\\[\\s*(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)+)\\s*\\]")
	placeholderScanRe = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalBracketRe = regexp.MustCompile(`\?\.\s*\[`)
	optionalChainRe   = regexp.MustCompile(`\?\.\s*([A-Za-z_$])`)
	optionalCallRe    = regexp.MustCompile(`\?\.\(`)
	identRe           = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// isInertContent names elements whose content a browser
// never parses as markup (raw text / RCDATA), plus
// template and noscript (scripting enabled) content.
func isInertContent(name string) bool {
	switch name {
	case "style", "textarea", "title", "xmp", "noembed",
		"noframes", "iframe", "template", "noscript",
		"plaintext":
		return true
	}
	return false
}

// skipInertContent returns the index just past the
// matching close tag for inert content starting at i
// (template nesting counted; plaintext runs to EOF).
func skipInertContent(body, lower string, i int, name string) int {
	if name == "plaintext" {
		return len(body)
	}
	depth := 1
	for i < len(body) {
		close := strings.Index(lower[i:], "</"+name)
		if close < 0 {
			return len(body)
		}
		close += i
		after := close + 2 + len(name)
		if after < len(lower) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			i = after // e.g. </textareax> is not a close
			continue
		}
		if name == "template" {
			// A nested <template> before this close
			// deepens; its close is consumed first.
			if open := strings.Index(lower[i:], "<template"); open >= 0 && i+open < close {
				oa := i + open + len("<template")
				if oa >= len(lower) ||
					strings.ContainsRune(" \t\n\f\r/>", rune(lower[oa])) {
					depth++
					i = oa
					continue
				}
			}
		}
		gt := strings.IndexByte(body[close:], '>')
		if gt < 0 {
			return len(body)
		}
		i = close + gt + 1
		depth--
		if depth == 0 {
			return i
		}
	}
	return i
}

// isEventHandlerAttr reports whether attr is a real HTML
// event-handler content attribute name (lower-cased by
// parseAttrs). Anything else starting with "on" is inert
// data, however handler-shaped its value looks.
func isEventHandlerAttr(attr string) bool {
	return eventHandlerAttrs[attr]
}

var eventHandlerAttrs = map[string]bool{
	"onabort": true, "onafterprint": true,
	"onanimationcancel": true, "onanimationend": true,
	"onanimationiteration": true, "onanimationstart": true,
	"onauxclick": true, "onbeforeinput": true,
	"onbeforematch": true, "onbeforeprint": true,
	"onbeforetoggle": true, "onbeforeunload": true,
	"onblur": true, "oncancel": true, "oncanplay": true,
	"oncanplaythrough": true, "onchange": true,
	"onclick": true, "onclose": true,
	"oncontentvisibilityautostatechange": true,
	"oncontextlost":                      true, "oncontextmenu": true,
	"oncontextrestored": true, "oncopy": true,
	"oncuechange": true, "oncut": true, "ondblclick": true,
	"ondrag": true, "ondragend": true, "ondragenter": true,
	"ondragleave": true, "ondragover": true,
	"ondragstart": true, "ondrop": true,
	"ondurationchange": true, "onemptied": true,
	"onended": true, "onenterpictureinpicture": true,
	"onerror": true, "onfocus": true, "onfocusin": true,
	"onfocusout": true, "onformdata": true,
	"ongotpointercapture": true, "onhashchange": true,
	"oninput": true, "oninvalid": true, "onkeydown": true,
	"onkeypress": true, "onkeyup": true,
	"onlanguagechange": true, "onleavepictureinpicture": true,
	"onload": true, "onloadeddata": true,
	"onloadedmetadata": true, "onloadstart": true,
	"onlostpointercapture": true, "onmessage": true,
	"onmessageerror": true, "onmousedown": true,
	"onmouseenter": true, "onmouseleave": true,
	"onmousemove": true, "onmouseout": true,
	"onmouseover": true, "onmouseup": true,
	"onoffline": true, "ononline": true, "onpagehide": true,
	"onpageshow": true, "onpaste": true, "onpause": true,
	"onplay": true, "onplaying": true,
	"onpointercancel": true, "onpointerdown": true,
	"onpointerenter": true, "onpointerleave": true,
	"onpointermove": true, "onpointerout": true,
	"onpointerover": true, "onpointerrawupdate": true,
	"onpointerup": true, "onpopstate": true,
	"onprogress": true, "onratechange": true,
	"onreadystatechange": true, "onrejectionhandled": true,
	"onreset": true, "onresize": true, "onscroll": true,
	"onscrollend": true, "onsearch": true,
	"onsecuritypolicyviolation": true, "onseeked": true,
	"onseeking": true, "onselect": true, "onshow": true,
	"onslotchange": true, "onstalled": true,
	"onstorage": true, "onsubmit": true, "onsuspend": true,
	"ontimeupdate": true, "ontoggle": true,
	"ontouchcancel": true, "ontouchend": true,
	"ontouchmove": true, "ontouchstart": true,
	"ontransitioncancel": true, "ontransitionend": true,
	"ontransitionrun": true, "ontransitionstart": true,
	"onunhandledrejection": true, "onunload": true,
	"onvolumechange": true, "onwaiting": true,
	"onwheel": true,
}

// scriptClose finds the index of the real </script
// close tag at or after from, honouring the script-data
// escaped states: <!-- enters the escaped state, a
// nested <script> the double-escaped state where
// </script> only exits the double escape, and -->
// returns to plain script data (lane AP 2026-12-29).
func scriptClose(lower string, from int) int {
	const (
		plain = iota
		escaped
		doubleEscaped
	)
	state := plain
	for i := from; i < len(lower); {
		next, needle := -1, ""
		for _, n := range []string{"<!--", "<script", "</script", "-->"} {
			if j := strings.Index(lower[i:], n); j >= 0 &&
				(next < 0 || i+j < next) {
				next, needle = i+j, n
			}
		}
		if next < 0 {
			return -1
		}
		after := next + len(needle)
		delimited := after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after]))
		switch needle {
		case "<!--":
			if state == plain {
				state = escaped
			}
		case "<script":
			if state == escaped && delimited {
				state = doubleEscaped
			}
		case "</script":
			if delimited {
				if state == doubleEscaped {
					state = escaped
				} else {
					return next
				}
			}
		case "-->":
			state = plain
		}
		i = after
	}
	return -1
}

// parseAttrs tokenises a tag's attribute text: exact names
// (lower-cased, first duplicate wins), quoted values
// consumed whole and entity-decoded.
func parseAttrs(s string) map[string]string {
	attrs := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' && s[i] != '/' && s[i] != '>' {
			i++
		}
		name := lowerASCII(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				vstart := i
				for i < len(s) && s[i] != q {
					i++
				}
				value = s[vstart:i]
				if i < len(s) {
					i++
				}
			} else {
				vstart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[vstart:i]
			}
		}
		if name != "" {
			if _, dup := attrs[name]; !dup {
				attrs[name] = decodeAttrValue(value)
			}
		}
	}
	return attrs
}

// decodeAttrValue entity-decodes an attribute value as
// browsers do: numeric references decode with or
// without a semicolon, but a legacy named reference
// without a semicolon followed by = or an alphanumeric
// is literal text in an attribute (the historical
// exception), so &quotx is not a quote while &quot;
// is. html.UnescapeString has no attribute context, so
// literal spellings are protected before it runs
// (lane AP 2026-12-29).
func decodeAttrValue(v string) string {
	if !strings.Contains(v, "&") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); {
		if v[i] != '&' {
			b.WriteByte(v[i])
			i++
			continue
		}
		j := i + 1
		for j < len(v) && isASCIIAlnum(v[j]) {
			j++
		}
		run := v[i+1 : j]
		protect := false
		if run != "" && !(j < len(v) && v[j] == ';' && knownEntity(run)) {
			for p := min(len(run), 10); p >= 2; p-- {
				if !legacyEntity(run[:p]) {
					continue
				}
				protect = p < len(run) || j < len(v) && v[j] == '='
				break
			}
		}
		if protect {
			b.WriteString("&amp;")
			b.WriteString(run)
			i = j
			continue
		}
		b.WriteByte('&')
		i++
	}
	return html.UnescapeString(b.String())
}

// knownEntity reports whether &name; is a named
// character reference; legacyEntity whether &name
// decodes without a semicolon.
func knownEntity(name string) bool {
	s := "&" + name + ";"
	out := html.UnescapeString(s)
	return out != s && len([]rune(out)) == 1
}

func legacyEntity(name string) bool {
	// Exactness matters: &copyx! decodes its copy
	// prefix, but copyx is not itself a legacy name.
	s := "&" + name + "!"
	out := html.UnescapeString(s)
	return out != s && len([]rune(out)) == 2
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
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
	// window?.['Name'] is window['Name']: drop the ?.
	// before the bracket so bracket normalisation
	// yields one dot, not two.
	code = optionalBracketRe.ReplaceAllString(code, "[")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	// window['Na'+'me'] is window['Name']: fold a
	// concatenated literal member name into one
	// placeholder before bracket normalisation.
	code = bracketConcatRe.ReplaceAllStringFunc(code, func(m string) string {
		var value strings.Builder
		for _, sub := range placeholderScanRe.FindAllStringSubmatch(m, -1) {
			value.WriteString(literalValue(literals, sub[1]))
		}
		literals = append(literals, value.String())
		return "[\x01" + strconv.Itoa(len(literals)-1) + "\x02]"
	})
	// Alias/Reflect normalisation runs before bracket
	// folding (Reflect.construct(Function, ['x']) would
	// lose its array to .x) and again after it
	// (const e = window['eval'] only folds then).
	code = normalizeAliasReflect(code, literals)
	code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketMemberRe.FindStringSubmatch(m)
		n, err := strconv.Atoi(sub[1])
		if err != nil || n < 0 || n >= len(literals) || !identRe.MatchString(literals[n]) {
			return m
		}
		return "." + literals[n]
	})
	code = normalizeAliasReflect(code, literals)
	return code, literals
}

func lexInto(src string, out *strings.Builder, literals *[]string) {
	prevSignificant := byte(0)
	// prevWord is the identifier immediately before the
	// cursor, so a regex literal after a keyword
	// (return /re/, typeof /re/) is not mistaken for
	// division and its contents scanned as code.
	prevWord := ""
	if strings.HasPrefix(src, "#!") {
		// Hashbang line: not code.
		if nl := strings.IndexByte(src, '\n'); nl >= 0 {
			src = src[nl:]
		} else {
			src = ""
		}
	}
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
		*literals = append(*literals, value)
		prevSignificant = '"'
		prevWord = ""
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case strings.HasPrefix(src[i:], "<!--"):
			// Annex B HTML-like comment: to end of line.
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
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
		case c == '`':
			i = scanTemplate(src, i, out, literals, emitLiteral)
			prevSignificant = '"'
			prevWord = ""
		case c == '/' && regexAllowed(prevSignificant, prevWord):
			i = scanRegex(src, i)
			out.WriteString("0")
			prevSignificant = '0'
			prevWord = ""
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				if decoded == "_" || decoded == "$" ||
					len(decoded) == 1 && isASCIIAlnum(decoded[0]) {
					out.WriteString(decoded)
					prevSignificant = 'a'
					prevWord += decoded
				} else {
					out.WriteByte(' ')
					prevWord = ""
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
				prevWord = "\x00"
			}
			i += size
		default:
			out.WriteByte(c)
			if !isHTMLSpace(c) && c != '\v' {
				prevSignificant = c
				if isASCIIAlnum(c) || c == '_' || c == '$' {
					if len(prevWord) < 16 {
						prevWord += string(c)
					}
				} else {
					prevWord = ""
				}
			}
			i++
		}
	}
}

func regexAllowed(prev byte, prevWord string) bool {
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';',
		'+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	// After a keyword a slash opens a regex literal,
	// not division: return /re/, typeof /re/, case /re/.
	switch prevWord {
	case "return", "typeof", "case", "delete", "void",
		"in", "of", "instanceof", "new", "throw",
		"yield", "await", "else", "do":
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
			decoded, next := decodeEscape(src, j, true)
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
			decoded, next := decodeEscape(src, j, false)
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
			var discard strings.Builder
			var lits []string
			i = scanTemplate(src, i, &discard, &lits, func(string) {}) - 1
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

// decodeEscape decodes one escape at src[i]. Legacy
// octal escapes (\152 is 'j') decode only in quoted
// strings, where sloppy-mode handlers allow them;
// template literals reject them (review 2026-12-29).
func decodeEscape(src string, i int, allowOctal bool) (string, int) {
	c := src[i+1]
	if allowOctal && c >= '0' && c <= '7' {
		maxDigits := 2
		if c <= '3' {
			maxDigits = 3
		}
		value, digits := 0, 0
		for digits < maxDigits && i+1+digits < len(src) &&
			src[i+1+digits] >= '0' && src[i+1+digits] <= '7' {
			value = value*8 + int(src[i+1+digits]-'0')
			digits++
		}
		return string(rune(value)), i + 1 + digits
	}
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
