package idleguard

import (
	"html"
	"net/url"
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
	optionalBracketRe = regexp.MustCompile(`\?\.\[`)
	optionalChainRe   = regexp.MustCompile(`\?\.\s*([A-Za-z_$])`)
	optionalCallRe    = regexp.MustCompile(`\?\.\(`)
	identRe           = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// extractJS returns the executable JS snippets in a body.
func extractJS(body string) []string {
	return extractJSAt(body, 0)
}

func extractJSAt(body string, depth int) []string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if !strings.HasPrefix(trimmed, "<") {
		return []string{body}
	}
	lower := strings.ToLower(body)
	var out []string
	sawMarkup := false
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			sawMarkup = true
			continue
		}
		// Tag name.
		k := i + 1
		if k < len(body) && body[k] == '/' {
			k++
		}
		start := k
		for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
			k++
		}
		if start == k {
			i++
			continue
		}
		name := lower[start:k]
		// Opening tag end, quote-aware.
		end := k
		var quote byte
		for end < len(body) {
			c := body[end]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			end++
		}
		if end >= len(body) {
			break
		}
		sawMarkup = true
		attrs := parseAttrs(body[k:end])
		if name == "script" && body[i+1] != '/' {
			contentStart := end + 1
			close := scriptClose(lower, contentStart)
			var content string
			if close < 0 {
				content = body[contentStart:]
				i = len(body)
			} else {
				content = body[contentStart:close]
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			}
			if _, hasSrc := attrs["src"]; !hasSrc && executableScriptType(attrs["type"]) {
				out = append(out, content)
			}
			continue
		}
		for attr, value := range attrs {
			if isEventHandlerAttr(attr) {
				out = append(out, value)
			}
		}
		if body[i+1] != '/' {
			// javascript: URLs execute on activation for
			// links, forms and submit buttons only.
			for _, attr := range []string{"href", "action", "formaction"} {
				if value, ok := attrs[attr]; ok && javascriptURLAttr(name, attr) {
					if code, ok := javascriptURLCode(value); ok {
						out = append(out, code)
					}
				}
			}
			// An iframe srcdoc is an inline document; a
			// sandbox without allow-scripts keeps it inert.
			if name == "iframe" && depth < 8 {
				if srcdoc, ok := attrs["srcdoc"]; ok && srcdocScriptsAllowed(attrs) {
					out = append(out, extractJSAt(srcdoc, depth+1)...)
				}
			}
		}
		opening := body[i+1] != '/'
		i = end + 1
		if opening {
			// Content of raw-text/RCDATA elements, template
			// (inert until cloned), noscript (scripting on)
			// and iframe fallback is not executable markup:
			// a script quoted there never runs.
			switch name {
			case "plaintext":
				i = len(body)
			case "template":
				i = skipTemplate(body, lower, i)
			case "textarea", "title", "style", "xmp", "iframe",
				"noembed", "noframes", "noscript":
				i = skipRawText(body, lower, i, name)
			}
		}
	}
	if !sawMarkup {
		return []string{body}
	}
	return out
}

// scriptClose finds the index of a real </script close tag
// (name followed by whitespace, / or >) at or after from.
func scriptClose(lower string, from int) int {
	for {
		i := strings.Index(lower[from:], "</script")
		if i < 0 {
			return -1
		}
		i += from
		after := i + len("</script")
		if after >= len(lower) || strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

// tagBoundary reports whether the byte at i ends a tag
// name (whitespace, solidus, > or end of input).
func tagBoundary(lower string, i int) bool {
	return i >= len(lower) ||
		strings.ContainsRune(" \t\n\f\r/>", rune(lower[i]))
}

// skipRawText returns the index just past the matching
// </name> close tag, or the end of the body.
func skipRawText(body, lower string, from int, name string) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return len(body)
		}
		i += from
		if tagBoundary(lower, i+len(needle)) {
			gt := strings.IndexByte(body[i:], '>')
			if gt < 0 {
				return len(body)
			}
			return i + gt + 1
		}
		from = i + len(needle)
	}
}

// skipTemplate returns the index just past the </template>
// matching the template whose content starts at from,
// honouring nested templates, comments and raw-text
// elements quoted inside.
func skipTemplate(body, lower string, from int) int {
	depth := 1
	for i := from; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return len(body)
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				return len(body)
			}
			i += 4 + end + 3
			continue
		}
		k := i + 1
		closing := k < len(body) && body[k] == '/'
		if closing {
			k++
		}
		start := k
		for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
			k++
		}
		if start == k {
			i++
			continue
		}
		name := lower[start:k]
		// Opening tag end, quote-aware.
		end := k
		var quote byte
		for end < len(body) {
			c := body[end]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			end++
		}
		if end >= len(body) {
			return len(body)
		}
		i = end + 1
		switch {
		case name == "template" && !closing:
			depth++
		case name == "template" && closing:
			depth--
			if depth == 0 {
				return i
			}
		case !closing && (name == "script" || name == "style" ||
			name == "textarea" || name == "title" || name == "xmp" ||
			name == "iframe" || name == "noscript"):
			i = skipRawText(body, lower, i, name)
		}
	}
	return len(body)
}

// eventHandlerAttrs is the set of standard event-handler
// content attributes; other on* attributes (once, only, a
// framework's custom attribute) hold no executable code.
var eventHandlerAttrs = map[string]bool{}

func init() {
	for _, name := range strings.Fields(
		"abort afterprint animationcancel animationend " +
			"animationiteration animationstart auxclick beforeinput " +
			"beforematch beforeprint beforetoggle beforeunload blur " +
			"cancel canplay canplaythrough change click close " +
			"contextlost contextmenu contextrestored copy cuechange " +
			"cut dblclick devicemotion deviceorientation drag dragend " +
			"dragenter dragleave dragover dragstart drop " +
			"durationchange emptied ended error focus focusin " +
			"focusout formdata fullscreenchange gamepadconnected " +
			"gamepaddisconnected gotpointercapture hashchange input " +
			"invalid keydown keypress keyup languagechange load " +
			"loadeddata loadedmetadata loadstart lostpointercapture " +
			"message messageerror mousedown mouseenter mouseleave " +
			"mousemove mouseout mouseover mouseup offline online " +
			"orientationchange pagehide pageshow paste pause play " +
			"playing pointercancel pointerdown pointerenter " +
			"pointerleave pointerlockchange pointerlockerror " +
			"pointermove pointerout pointerover pointerup popstate " +
			"progress ratechange readystatechange rejectionhandled " +
			"reset resize scroll scrollend search " +
			"securitypolicyviolation seeked seeking select slotchange " +
			"stalled storage submit suspend timeupdate toggle " +
			"touchcancel touchend touchmove touchstart " +
			"transitioncancel transitionend transitionrun " +
			"transitionstart unhandledrejection unload " +
			"visibilitychange volumechange waiting webkitfullscreenchange " +
			"mozfullscreenchange msfullscreenchange wheel") {
		eventHandlerAttrs["on"+name] = true
	}
}

func isEventHandlerAttr(attr string) bool {
	return eventHandlerAttrs[attr]
}

// javascriptURLAttr reports whether this element/attribute
// pair runs a javascript: URL on activation.
func javascriptURLAttr(tag, attr string) bool {
	switch attr {
	case "href":
		return tag == "a" || tag == "area"
	case "action":
		return tag == "form"
	case "formaction":
		return tag == "button" || tag == "input"
	}
	return false
}

// javascriptURLCode extracts the code of a javascript:
// URL as a browser reads it: tab/LF/CR stripped anywhere,
// leading C0/space trimmed, scheme case-insensitive.
func javascriptURLCode(value string) (string, bool) {
	value = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(value)
	value = strings.TrimLeftFunc(value, func(r rune) bool { return r <= 0x20 })
	if len(value) < len("javascript:") ||
		!strings.EqualFold(value[:len("javascript:")], "javascript:") {
		return "", false
	}
	code := value[len("javascript:"):]
	if decoded, err := url.PathUnescape(code); err == nil {
		code = decoded
	}
	return code, true
}

// srcdocScriptsAllowed reports whether an iframe's
// sandbox (if any) permits scripts in its srcdoc.
func srcdocScriptsAllowed(attrs map[string]string) bool {
	sandbox, ok := attrs["sandbox"]
	if !ok {
		return true
	}
	for _, token := range strings.Fields(strings.ToLower(sandbox)) {
		if token == "allow-scripts" {
			return true
		}
	}
	return false
}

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
		name := strings.ToLower(s[start:i])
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
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return attrs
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
	if strings.HasPrefix(src, "#!") {
		// Hashbang line in a standalone script body.
		if nl := strings.IndexByte(src, '\n'); nl >= 0 {
			src = src[nl:]
		} else {
			src = ""
		}
	}
	var out strings.Builder
	var literals []string
	lexInto(src, &out, &literals)
	code := out.String()
	code = optionalCallRe.ReplaceAllString(code, "(")
	code = optionalBracketRe.ReplaceAllString(code, "[")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	code = bracketConcatRe.ReplaceAllStringFunc(code, func(m string) string {
		name := ""
		for _, p := range placeholderScanRe.FindAllStringSubmatch(m, -1) {
			name += literalValue(literals, p[1])
		}
		if !identRe.MatchString(name) {
			return m
		}
		return "." + name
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

// lexInto is a single linear pass (wave 31): template
// literals and their interpolations are tracked on an
// explicit stack, so deeply nested templates cannot make
// the scan quadratic/exponential the way re-lexing each
// interpolation did. A plain template segment becomes one
// placeholder; interpolated expressions are real code and
// are lexed in place between placeholders.
func lexInto(src string, out *strings.Builder, literals *[]string) {
	prevSignificant := byte(0)
	// lineStart tracks "only whitespace since the last line
	// terminator" for the Annex B HTML-like comments:
	// <!-- opens a line comment anywhere, --> only at the
	// start of a line (a-->b stays decrement-compare).
	lineStart := true
	// lastWord is the identifier just lexed (for keyword-
	// before-regex disambiguation); wordDot marks it as a
	// property name (obj.return / 2 is division).
	var lastWord strings.Builder
	wordDot := false
	// prevPostfix marks a postfix ++/-- just lexed, so the
	// slash after it is division, not a regex opener.
	prevPostfix := false
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
		*literals = append(*literals, value)
		prevSignificant = '"'
		lineStart = false
		lastWord.Reset()
		prevPostfix = false
	}
	type frame struct {
		template bool
		value    strings.Builder
		depth    int // brace depth inside an interpolation
	}
	var stack []*frame
	inTemplate := func() bool {
		return len(stack) > 0 && stack[len(stack)-1].template
	}
	for i := 0; i < len(src); {
		c := src[i]
		if inTemplate() {
			top := stack[len(stack)-1]
			switch {
			case c == '`':
				emitLiteral(top.value.String())
				stack = stack[:len(stack)-1]
				i++
			case c == '$' && i+1 < len(src) && src[i+1] == '{':
				emitLiteral(top.value.String())
				top.value.Reset()
				stack = append(stack, &frame{})
				prevSignificant = 0
				lineStart = false
				i += 2
			case c == '\\' && i+1 < len(src):
				decoded, next := decodeEscape(src, i)
				top.value.WriteString(decoded)
				i = next
			default:
				top.value.WriteByte(c)
				i++
			}
			continue
		}
		switch {
		case strings.HasPrefix(src[i:], "<!--") ||
			lineStart && strings.HasPrefix(src[i:], "-->"):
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
				if strings.Contains(src[i:i+2+end], "\n") {
					lineStart = true
				}
				i += 2 + end + 2
			}
			out.WriteByte(' ')
		case c == '\'' || c == '"':
			value, next := scanQuoted(src, i)
			emitLiteral(value)
			i = next
		case c == '`':
			stack = append(stack, &frame{template: true})
			lineStart = false
			lastWord.Reset()
			prevPostfix = false
			i++
		case c == '/' && !prevPostfix &&
			(regexAllowed(prevSignificant) ||
				!wordDot && regexAfterKeyword(lastWord.String())):
			i = scanRegex(src, i)
			out.WriteString("0")
			prevSignificant = '0'
			lineStart = false
			lastWord.Reset()
			prevPostfix = false
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			lineStart = false
			prevPostfix = false
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				if decoded == "_" || decoded == "$" ||
					len(decoded) == 1 && isASCIIAlnum(decoded[0]) {
					if lastWord.Len() == 0 {
						wordDot = prevSignificant == '.'
					}
					lastWord.WriteString(decoded)
					out.WriteString(decoded)
					prevSignificant = 'a'
				} else {
					out.WriteByte(' ')
					lastWord.Reset()
				}
				i = next
			} else {
				out.WriteByte(' ')
				lastWord.Reset()
				i += 2
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(src[i:])
			if unicode.IsSpace(r) || r == '\ufeff' {
				out.WriteByte(' ')
				if r == '\u2028' || r == '\u2029' {
					lineStart = true
				}
			} else {
				if lastWord.Len() == 0 {
					wordDot = prevSignificant == '.'
				}
				lastWord.WriteByte('a')
				out.WriteString(src[i : i+size])
				prevSignificant = 'a'
				lineStart = false
				prevPostfix = false
			}
			i += size
		case (c == '+' || c == '-') && i+1 < len(src) && src[i+1] == c:
			// ++/--: postfix after an operand, so a
			// following slash divides; prefix otherwise.
			prevPostfix = isIdentByte(prevSignificant) ||
				prevSignificant == ')' || prevSignificant == ']' ||
				prevSignificant == '"'
			out.WriteString(src[i : i+2])
			prevSignificant = c
			lineStart = false
			lastWord.Reset()
			i += 2
		default:
			if c == '{' && len(stack) > 0 && !stack[len(stack)-1].template {
				stack[len(stack)-1].depth++
			}
			if c == '}' && len(stack) > 0 && !stack[len(stack)-1].template {
				top := stack[len(stack)-1]
				if top.depth == 0 {
					// End of interpolation: resume the
					// template segment below.
					stack = stack[:len(stack)-1]
					out.WriteByte(' ')
					prevSignificant = '"'
					lineStart = false
					lastWord.Reset()
					prevPostfix = false
					i++
					continue
				}
				top.depth--
			}
			out.WriteByte(c)
			if c == '\n' || c == '\r' {
				lineStart = true
			} else if !isHTMLSpace(c) && c != '\v' {
				if isIdentByte(c) {
					if lastWord.Len() == 0 {
						wordDot = prevSignificant == '.'
					}
					lastWord.WriteByte(c)
				} else {
					lastWord.Reset()
				}
				prevSignificant = c
				lineStart = false
				prevPostfix = false
			}
			i++
		}
	}
	// Unterminated templates: mark the value so it can
	// never pose as a valid literal argument.
	for _, f := range stack {
		if f.template {
			emitLiteral(f.value.String() + "\x00")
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

// regexAfterKeyword reports whether a slash after this
// keyword opens a regex literal (return /re/, typeof /re/)
// rather than dividing.
func regexAfterKeyword(word string) bool {
	switch word {
	case "return", "typeof", "case", "delete", "void", "in",
		"instanceof", "of", "yield", "await", "else", "do",
		"new", "throw":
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
