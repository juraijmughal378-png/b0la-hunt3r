package syncguard

import (
	"html"
	"regexp"
	"sort"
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
	bracketMemberRe  = regexp.MustCompile("\\[\\s*(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s*\\]")
	placeholderIdxRe = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalChainRe  = regexp.MustCompile(`\?\.\s*([A-Za-z_$\[])`)
	optionalCallRe   = regexp.MustCompile(`\?\.\(`)
	identRe          = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// extractJS returns the executable JS snippets in a body.
func extractJS(body string) []string {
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
		isClose := body[i+1] == '/'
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
		if name == "script" && !isClose {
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
		// Only real event-handler content attributes are
		// executable; lookalikes (once=, onbanana=) are
		// inert data attributes. Sorted for determinism.
		names := make([]string, 0, len(attrs))
		for attr := range attrs {
			names = append(names, attr)
		}
		sort.Strings(names)
		for _, attr := range names {
			if !isClose && eventHandlerAttrs[attr] {
				out = append(out, attrs[attr])
			}
		}
		i = end + 1
		// Raw-text / RCDATA / inert-container content is
		// not markup: a script quoted inside textarea,
		// title, style, template, noscript and friends
		// never runs as served. <plaintext> makes the
		// rest of the body text.
		if !isClose && name == "plaintext" {
			break
		}
		if !isClose && inertContainers[name] {
			i = skipInertContent(body, lower, i, name, 0)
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

// inertContainers hold text or a separate fragment, not
// live markup: script/handler shapes quoted inside them
// do not run as served (template content runs only if
// cloned by script; noscript content is text when
// scripting is on; iframe fallback is not rendered).
var inertContainers = map[string]bool{
	"textarea": true, "title": true, "style": true,
	"template": true, "noscript": true, "xmp": true,
	"iframe": true, "noembed": true, "noframes": true,
}

// skipInertContent returns the index just past the close
// tag matching the inert container opened before from.
// Template nesting is counted; raw-text elements nested
// in a template are skipped whole so a close tag quoted
// in their text cannot end the template early.
func skipInertContent(body, lower string, from int, name string, depth int) int {
	if depth > 32 {
		return len(body)
	}
	if name != "template" {
		close := elementClose(lower, from, name)
		if close < 0 {
			return len(body)
		}
		gt := strings.IndexByte(body[close:], '>')
		if gt < 0 {
			return len(body)
		}
		return close + gt + 1
	}
	nest := 1
	for i := from; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return len(body)
		}
		i += j
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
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
		tag := lower[start:k]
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
		case tag == "template" && !closing:
			nest++
		case tag == "template" && closing:
			nest--
			if nest == 0 {
				return i
			}
		case !closing && (inertContainers[tag] || tag == "script"):
			i = skipInertContent(body, lower, i, tag, depth+1)
		}
	}
	return len(body)
}

// elementClose finds a real </name close tag at or after
// from (name followed by whitespace, / or >).
func elementClose(lower string, from int, name string) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return -1
		}
		i += from
		after := i + len(needle)
		if after >= len(lower) || strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

// eventHandlerAttrs is the HTML event-handler content
// attribute set (global, window and common element
// handlers). Anything else spelled on* is inert data.
var eventHandlerAttrs = map[string]bool{}

func init() {
	for _, name := range strings.Fields(`onabort onafterprint onanimationcancel
		onanimationend onanimationiteration onanimationstart onauxclick
		onbeforeinput onbeforematch onbeforeprint onbeforetoggle onbeforeunload
		onblur oncancel oncanplay oncanplaythrough onchange onclick onclose
		oncontentvisibilityautostatechange oncontextlost oncontextmenu
		oncontextrestored oncopy oncuechange oncut ondblclick ondevicemotion
		ondeviceorientation ondrag ondragend ondragenter ondragleave ondragover
		ondragstart ondrop ondurationchange onemptied onended onerror onfocus
		onfocusin onfocusout onformdata onfreeze ongamepadconnected
		ongamepaddisconnected ongotpointercapture onhashchange oninput oninvalid
		onkeydown onkeypress onkeyup onlanguagechange onload onloadeddata
		onloadedmetadata onloadstart onlostpointercapture onmessage
		onmessageerror onmousedown onmouseenter onmouseleave onmousemove
		onmouseout onmouseover onmouseup onmousewheel onoffline ononline
		onpagehide onpagereveal onpageshow onpageswap onpaste onpause onplay
		onplaying onpointercancel onpointerdown onpointerenter onpointerleave
		onpointermove onpointerout onpointerover onpointerrawupdate onpointerup
		onpopstate onprogress onratechange onreadystatechange onrejectionhandled
		onreset onresize onscroll onscrollend onscrollsnapchange
		onscrollsnapchanging onsearch onsecuritypolicyviolation onseeked
		onseeking onselect onselectionchange onselectstart onslotchange
		onstalled onstorage onsubmit onsuspend ontimeupdate ontoggle ontouchcancel
		ontouchend ontouchmove ontouchstart ontransitioncancel ontransitionend
		ontransitionrun ontransitionstart onunhandledrejection onunload
		onvisibilitychange onvolumechange onwaiting onwheel`) {
		eventHandlerAttrs[name] = true
	}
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
	var out strings.Builder
	var literals []string
	lexInto(src, &out, &literals, 0)
	code := out.String()
	code = strings.ReplaceAll(code, "?.[", "[")
	code = optionalCallRe.ReplaceAllString(code, "(")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketMemberRe.FindStringSubmatch(m)
		name := ""
		for _, idx := range placeholderIdxRe.FindAllStringSubmatch(sub[1], -1) {
			n, err := strconv.Atoi(idx[1])
			if err != nil || n < 0 || n >= len(literals) {
				return m
			}
			name += literals[n]
			if len(name) > 64 {
				return m
			}
		}
		if !identRe.MatchString(name) {
			return m
		}
		return "." + name
	})
	return code, literals
}

func lexInto(src string, out *strings.Builder, literals *[]string, depth int) {
	prevSignificant := byte(0)
	prevWord := ""
	afterDot := false
	lineStart := true
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
		*literals = append(*literals, value)
		prevSignificant = '"'
		prevWord = ""
		afterDot = false
		lineStart = false
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case i == 0 && c == '#' && i+1 < len(src) && src[i+1] == '!':
			// Hashbang: comment to end of line.
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case strings.HasPrefix(src[i:], "<!--"):
			// Annex B HTML-like comment: to end of line.
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			prevWord = ""
		case lineStart && strings.HasPrefix(src[i:], "-->"):
			// Annex B HTML-like close comment, only at
			// the start of a line (else it is -- >).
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
		case c == '`':
			i = scanTemplate(src, i, out, literals, emitLiteral, depth)
			prevSignificant = '"'
		case c == '/' && (regexAllowed(prevSignificant) || regexAfterKeyword(prevWord)):
			i = scanRegex(src, i)
			out.WriteString("0")
			prevSignificant = '0'
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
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
				if r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' {
					lineStart = true
					prevWord = ""
				}
			} else {
				out.WriteString(src[i : i+size])
				prevSignificant = 'a'
				prevWord = ""
				lineStart = false
			}
			i += size
		case c == '\v' || c == '\f':
			// JS whitespace Go's \s does not fully cover.
			out.WriteByte(' ')
			i++
		default:
			out.WriteByte(c)
			if c == '\n' || c == '\r' {
				lineStart = true
				prevWord = ""
			} else if isIdentByte(c) {
				if !afterDot && len(prevWord) < 16 {
					// Cap: only keyword length matters, and
					// appending to a body-length identifier
					// is quadratic.
					prevWord += string(c)
				}
				prevSignificant = c
				lineStart = false
			} else if !isHTMLSpace(c) {
				prevSignificant = c
				if (c == '+' || c == '-') && i > 0 && src[i-1] == c &&
					(i < 2 || src[i-2] != c) {
					// x++ / y is division; x + /re/ and
					// x+++ /re/ keep the regex reading.
					prevSignificant = 'a'
				}
				prevWord = ""
				afterDot = c == '.'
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

// regexAfterKeyword reports whether a slash after this
// word starts a regex literal, not division (return /re/).
// Property names after a dot never reach here as words.
func regexAfterKeyword(word string) bool {
	switch word {
	case "return", "typeof", "case", "delete", "void", "in",
		"instanceof", "new", "yield", "await", "else", "do",
		"throw", "of":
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
	literals *[]string, emitLiteral func(string), depth int) int {
	if depth > 32 {
		// Pathologically nested templates: consume to the
		// next unescaped backtick without recursing, so
		// matching-brace scans cannot go quadratic.
		j := i + 1
		for j < len(src) {
			if src[j] == '\\' {
				j += 2
				continue
			}
			if src[j] == '`' {
				j++
				break
			}
			j++
		}
		emitLiteral("")
		return j
	}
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
			end := matchingBrace(src, j+1, depth)
			lexInto(src[j+2:end], out, literals, depth+1)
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
func matchingBrace(src string, open, depth int) int {
	nest := 0
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '\'', '"':
			_, next := scanQuoted(src, i)
			i = next - 1
		case '`':
			i = skipTemplate(src, i, depth+1) - 1
		case '{':
			nest++
		case '}':
			nest--
			if nest == 0 {
				return i
			}
		}
	}
	return len(src)
}

// skipTemplate returns the index just past the template
// literal at i without lexing its interpolations.
// matchingBrace uses it so nested templates are skipped
// once, not re-lexed at every nesting level (which made
// deeply nested templates exponential).
func skipTemplate(src string, i, depth int) int {
	j := i + 1
	if depth > 32 {
		for j < len(src) {
			if src[j] == '\\' {
				j += 2
				continue
			}
			if src[j] == '`' {
				return j + 1
			}
			j++
		}
		return j
	}
	for j < len(src) {
		switch {
		case src[j] == '\\':
			j += 2
		case src[j] == '`':
			return j + 1
		case src[j] == '$' && j+1 < len(src) && src[j+1] == '{':
			j = matchingBrace(src, j+1, depth) + 1
		default:
			j++
		}
	}
	return j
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
	case '0', '1', '2', '3', '4', '5', '6', '7':
		// Octal escape (sloppy-mode string spelling):
		// '\163ync' is the sync member name.
		v := int(c - '0')
		j := i + 2
		for j < len(src) && j < i+4 && src[j] >= '0' && src[j] <= '7' {
			v = v*8 + int(src[j]-'0')
			j++
		}
		return string(rune(v)), j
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
