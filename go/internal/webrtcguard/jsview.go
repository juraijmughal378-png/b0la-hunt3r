package webrtcguard

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// This file is the hardening-wave JS surface shared in
// shape with the other JS guards: only executable code is
// scanned (script elements with a JS type and no src, plus
// inline event-handler attributes, javascript: URLs and
// unsandboxed iframe srcdoc; a body that is not HTML
// is one script), comments are blanked, string/template
// literals become placeholders with decoded values in a
// table, regex literals are skipped, unicode whitespace is
// folded, and bracket member access / optional chaining
// are normalised to dot form. Code quoted in comments,
// strings or prose therefore neither flags nor hides a
// real call, and escape-spelled identifiers still match.

var (
	bracketMemberRe  = regexp.MustCompile("\\[\\s*(\\x01[0-9]+\\x02(?:\\s*\\+\\s*\\x01[0-9]+\\x02)*)\\s*\\]")
	placeholderIdxRe = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalChainRe  = regexp.MustCompile(`\?\.\s*([A-Za-z_$\[])`)
	optionalCallRe   = regexp.MustCompile(`\?\.\(`)
	identRe          = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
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
		if strings.HasPrefix(body[i:], "<![CDATA[") {
			// Foreign-content CDATA: quoted markup is text.
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				break
			}
			i += 9 + end + 3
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
			// A handler on the script element itself
			// still runs even when its inline body is
			// ignored (src present / non-JS type).
			out = appendHandlers(out, attrs)
			continue
		}
		if !isClose {
			out = appendHandlers(out, attrs)
		}
		if !isClose {
			// javascript: URLs execute on activation for
			// links, forms and submit buttons only.
			for _, attr := range []string{"href", "action", "formaction"} {
				value, ok := attrs[attr]
				if !ok || !javascriptURLAttr(name, attr) {
					continue
				}
				if code, ok := javascriptURLCode(value); ok {
					out = append(out, code)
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
			i = skipInertContent(body, lower, i, name)
		}
	}
	if !sawMarkup {
		return []string{body}
	}
	return out
}

// appendHandlers appends the executable event-handler
// attribute values of an opening tag. Only real handler
// content attributes count; lookalikes (once=, onbanana=)
// are inert data attributes. Sorted for determinism.
func appendHandlers(out []string, attrs map[string]string) []string {
	names := make([]string, 0, len(attrs))
	for attr := range attrs {
		names = append(names, attr)
	}
	sort.Strings(names)
	for _, attr := range names {
		if eventHandlerAttrs[attr] {
			out = append(out, attrs[attr])
		}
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
func skipInertContent(body, lower string, from int, name string) int {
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
	depth := 1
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
			depth++
		case tag == "template" && closing:
			depth--
			if depth == 0 {
				return i
			}
		case !closing && (inertContainers[tag] || tag == "script"):
			i = skipInertContent(body, lower, i, tag)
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
	for _, name := range strings.Fields(`onabort onactivate onafterprint
		onanimationcancel onanimationend onanimationiteration
		onanimationstart onauxclick onbeforeinput onbeforematch
		onbeforeprint onbeforetoggle onbeforeunload onbegin onblur
		oncancel oncanplay oncanplaythrough onchange onclick onclose
		oncontentvisibilityautostatechange oncontextlost
		oncontextmenu oncontextrestored oncopy oncuechange oncut
		ondblclick ondevicemotion ondeviceorientation ondrag
		ondragend ondragenter ondragleave ondragover ondragstart
		ondrop ondurationchange onemptied onend onended onerror
		onfocus onfocusin onfocusout onformdata onfreeze
		ongamepadconnected ongamepaddisconnected ongotpointercapture
		onhashchange oninput oninvalid onkeydown onkeypress onkeyup
		onlanguagechange onload onloadeddata onloadedmetadata
		onloadstart onlostpointercapture onmessage onmessageerror
		onmousedown onmouseenter onmouseleave onmousemove onmouseout
		onmouseover onmouseup onmousewheel onoffline ononline
		onpagehide onpagereveal onpageshow onpageswap onpaste
		onpause onplay onplaying onpointercancel onpointerdown
		onpointerenter onpointerleave onpointermove onpointerout
		onpointerover onpointerrawupdate onpointerup onpopstate
		onprogress onratechange onreadystatechange onrejectionhandled
		onrepeat onreset onresize onscroll onscrollend
		onscrollsnapchange onscrollsnapchanging onsearch
		onsecuritypolicyviolation onseeked onseeking onselect
		onselectionchange onselectstart onslotchange onstalled
		onstorage onsubmit onsuspend ontimeupdate ontoggle ontouchcancel
		ontouchend ontouchmove ontouchstart ontransitioncancel
		ontransitionend onunhandledrejection onunload
		onvisibilitychange onvolumechange onwaiting onwheel`) {
		eventHandlerAttrs[name] = true
	}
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
	value = wsStripReplacer.Replace(value)
	value = strings.TrimLeft(value, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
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
	var out strings.Builder
	var literals []string
	lexInto(src, 0, &out, &literals, 0, false)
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
		}
		if !identRe.MatchString(name) {
			return m
		}
		return "." + name
	})
	return code, literals
}

// maxTemplateDepth bounds template-literal nesting the
// lexer recurses into; deeper nesting is pathological and
// treated as one inert literal so a crafted body cannot
// force quadratic rescans or stack exhaustion.
const maxTemplateDepth = 64

// lexInto lexes src from start, returning where it
// stopped: len(src), or — when stopAtBrace is set (a
// template interpolation) — the index of the unmatched
// '}' that closes the interpolation. Single pass: the
// interpolation is lexed in place, never pre-scanned
// for its matching brace, so nested templates stay
// linear instead of rescanning per level.
func lexInto(src string, start int, out *strings.Builder, literals *[]string, depth int, stopAtBrace bool) int {
	prevSignificant := byte(0)
	prevWord := ""
	afterDot := false
	lineStart := true
	braceDepth := 0
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
		*literals = append(*literals, value)
		prevSignificant = '"'
		prevWord = ""
		afterDot = false
		lineStart = false
	}
	for i := start; i < len(src); {
		c := src[i]
		if stopAtBrace && c == '}' && braceDepth == 0 {
			return i
		}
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
		default:
			out.WriteByte(c)
			if c == '{' {
				braceDepth++
			} else if c == '}' && braceDepth > 0 {
				braceDepth--
			}
			if c == '\n' || c == '\r' {
				lineStart = true
				prevWord = ""
			} else if isIdentByte(c) {
				// Cap the tracked word: only keyword
				// comparison reads it, and an uncapped
				// append makes a huge identifier
				// quadratic.
				if !afterDot && len(prevWord) < 16 {
					prevWord += string(c)
				}
				prevSignificant = c
				lineStart = false
			} else if !isHTMLSpace(c) && c != '\v' {
				prevSignificant = c
				prevWord = ""
				afterDot = c == '.'
				lineStart = false
			}
			i++
		}
	}
	return len(src)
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
		"throw":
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
	if depth > maxTemplateDepth {
		emitLiteral("\x00")
		return len(src)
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
			end := lexInto(src, j+2, out, literals, depth+1, true)
			out.WriteByte(' ')
			if end < len(src) {
				j = end + 1 // consume the closing '}'
			} else {
				j = end
			}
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
		// A valid escape is at most \u{10FFFF}; bound
		// the search so repeated unterminated \u{
		// cannot rescan the rest of the body.
		window := src[i:]
		if len(window) > 12 {
			window = window[:12]
		}
		end := strings.IndexByte(window, '}')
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

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// codeView is the lexed view of one JS snippet (comments
// and regex literals blanked, literals as placeholders),
// kept for direct edge tests.
func codeView(body string) string {
	code, _ := lexJS(body)
	return code
}

// canonicalHost folds a host the way a browser's origin
// comparison does: case, a trailing dot, fullwidth and
// ideographic-dot spellings, IPv6 spelling (including
// IPv4-mapped forms) and WHATWG IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433).
func canonicalHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		}
		return r
	}, host)
	host = strings.ToLower(strings.Trim(host, "[]"))
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if v4, ok := whatwgIPv4(host); ok {
		return v4
	}
	return host
}

// whatwgIPv4 parses the WHATWG IPv4 forms: 1-4 dot parts in
// decimal, octal (leading 0) or hex (0x), the last part
// covering the remaining bytes.
func whatwgIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		v, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = v
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := last
	for i := 0; i < len(nums)-1; i++ {
		addr += nums[i] << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		addr>>24&0xff, addr>>16&0xff, addr>>8&0xff, addr&0xff), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	if len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X") {
		base, digits = 16, part[2:]
		if digits == "" {
			return 0, true
		}
	} else if len(part) >= 2 && part[0] == '0' {
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// isLoopbackCanonical reports whether a host is a loopback
// browsers treat as a secure context: localhost and its
// subdomains, the whole 127/8 range, and ::1 (including
// IPv4-mapped spellings). The host may be percent-encoded.
func isLoopbackCanonical(host string) bool {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = canonicalHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil && ip.To4()[0] == 127
}
