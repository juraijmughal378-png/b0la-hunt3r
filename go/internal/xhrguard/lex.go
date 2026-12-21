package xhrguard

import (
	"html"
	"net/url"
	"regexp"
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
	// Adjacent placeholders arise from a template member
	// name with literal interpolation: x[`op${'en'}`].
	bracketConcatRe = regexp.MustCompile(
		"\\[\\s*(\x01[0-9]+\x02(?:\\s*\\+?\\s*\x01[0-9]+\x02)+)\\s*\\]")
	bracketParenRe = regexp.MustCompile(
		"\\[\\s*\\(\\s*(\x01[0-9]+\x02)\\s*\\)\\s*\\]")
	placeholderScanRe = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalBracketRe = regexp.MustCompile(`\?\.\s*\[`)
	optionalChainRe   = regexp.MustCompile(`\?\.\s*([A-Za-z_$])`)
	optionalCallRe    = regexp.MustCompile(`\?\.\(`)
	identRe           = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// extractJS returns the executable JS snippets in a body.
func extractJS(body string) []string {
	return extractJSAt(body, 0)
}

// maxSrcdocDepth bounds nested iframe srcdoc documents
// scanned for executable code.
const maxSrcdocDepth = 8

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
		if i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?') {
			// Doctype, bogus comment (<?...>, <![CDATA[
			// in HTML content) or declaration: browsers
			// skip to the first >, so markup spelled
			// inside is inert text.
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			sawMarkup = true
			continue
		}
		if i+2 < len(body) && body[i+1] == '/' &&
			!isASCIIAlnum(body[i+2]) && body[i+2] != '>' {
			// Bogus comment (</ ...>): skipped to >.
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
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
		opening := body[i+1] != '/'
		if opening {
			// Only a real event-handler content
			// attribute on an opening tag runs:
			// onbanana= is inert data and attributes
			// on a closing tag are dropped by the
			// parser. This includes a script
			// element's own onload/onerror.
			for attr, value := range attrs {
				if isEventHandlerAttr(attr) {
					out = append(out, value)
				}
			}
			if depth < maxSrcdocDepth {
				// An iframe srcdoc is a nested HTML
				// document whose scripts run (and
				// srcdoc wins over src); a
				// javascript: URL on a navigable
				// element runs on activation.
				if name == "iframe" {
					if srcdoc, ok := attrs["srcdoc"]; ok {
						// srcdoc is an HTML document,
						// never a bare script: the
						// comment prefix forces markup
						// mode so plain text stays inert.
						out = append(out,
							extractJSAt("<!---->"+srcdoc, depth+1)...)
					}
				}
				if attr, ok := javascriptURLAttr(name); ok {
					_, hasSrcdoc := attrs["srcdoc"]
					if value, present := attrs[attr]; present &&
						!(name == "iframe" && hasSrcdoc) {
						if code, isJS := javascriptURLCode(value); isJS {
							out = append(out, code)
						}
					}
				}
			}
		}
		if name == "script" && opening {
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
		i = end + 1
		if opening && isInertContent(name) {
			// Raw-text, RCDATA, template and
			// noscript (scripting enabled) content
			// is inert text, never markup: a
			// <script> or handler spelled inside
			// <textarea>/<title>/<style>/<template>
			// does not run. The element's own
			// handler above is real and stays.
			i = skipInertContent(body, lower, i, name)
		}
	}
	if !sawMarkup {
		return []string{body}
	}
	return out
}

// javascriptURLAttr names the attribute whose
// javascript: URL a browser executes for this element,
// if any. An img/script src or a link href spelled
// javascript: never runs.
func javascriptURLAttr(name string) (string, bool) {
	switch name {
	case "a", "area":
		return "href", true
	case "form":
		return "action", true
	case "button", "input":
		return "formaction", true
	case "iframe", "frame":
		return "src", true
	}
	return "", false
}

// javascriptURLCode extracts the code of a javascript:
// URL the way a browser reads it: leading C0 controls
// and spaces strip, tab/LF/CR vanish anywhere, the
// scheme is case-insensitive, and the body is
// percent-decoded before it runs.
func javascriptURLCode(value string) (string, bool) {
	value = strings.TrimFunc(value, func(r rune) bool { return r <= ' ' })
	value = wsStripReplacer.Replace(value)
	const scheme = "javascript:"
	if len(value) < len(scheme) ||
		!strings.EqualFold(value[:len(scheme)], scheme) {
		return "", false
	}
	code := value[len(scheme):]
	if decoded, err := url.PathUnescape(code); err == nil {
		code = decoded
	}
	return code, true
}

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
// One pass over '<' positions: searching for the close
// tag afresh at every nested <template> would be
// quadratic on many nested templates.
func skipInertContent(body, lower string, i int, name string) int {
	if name == "plaintext" {
		return len(body)
	}
	depth := 1
	for i < len(body) {
		j := strings.IndexByte(lower[i:], '<')
		if j < 0 {
			return len(body)
		}
		i += j
		closing := strings.HasPrefix(lower[i:], "</"+name)
		opening := name == "template" &&
			strings.HasPrefix(lower[i:], "<template")
		if !closing && !opening {
			i++
			continue
		}
		after := i + len(name) + 1
		if closing {
			after++
		}
		if after < len(lower) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			i = after // e.g. </textareax> is not a close
			continue
		}
		if opening {
			depth++
			i = after
			continue
		}
		gt := strings.IndexByte(body[i:], '>')
		if gt < 0 {
			return len(body)
		}
		i += gt + 1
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
		if i == start {
			// Stray '>' or '=' where a name was
			// expected (an unquoted value can swallow
			// a quoted '>' and leave one behind):
			// skip it so tokenising always progresses.
			i++
			continue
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
	code = bracketParenRe.ReplaceAllString(code, "[$1]")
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

func lexInto(src string, out *strings.Builder, literals *[]string) {
	lexIntoDepth(src, out, literals, 0)
}

func lexIntoDepth(src string, out *strings.Builder, literals *[]string, depth int) {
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
			i = scanTemplateDepth(src, i, out, literals, emitLiteral, depth)
			prevSignificant = '"'
			prevWord = ""
		case c == '\x01' || c == '\x02':
			// Raw placeholder bytes in source are not a
			// string literal a browser ran: blank them
			// so they cannot forge a literal argument.
			out.WriteByte(' ')
			prevWord = ""
			i++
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

// maxTemplateDepth bounds template-interpolation nesting
// that is lexed as code. Each level rescans its remainder
// (matchingBrace, then the interpolation), so unbounded
// nesting is quadratic on a capped body; past the cap the
// literal is skipped whole and marked non-literal.
const maxTemplateDepth = 32

// scanTemplate handles a template literal: a plain one
// becomes one placeholder; interpolated expressions are
// real code and are lexed in place between placeholders.
func scanTemplate(src string, i int, out *strings.Builder,
	literals *[]string, emitLiteral func(string)) int {
	return scanTemplateDepth(src, i, out, literals, emitLiteral, 0)
}

func scanTemplateDepth(src string, i int, out *strings.Builder,
	literals *[]string, emitLiteral func(string), depth int) int {
	if depth >= maxTemplateDepth {
		emitLiteral("\x00")
		if end, ok := scanBalanced(src, i, true); ok {
			return end
		}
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
			end := matchingBrace(src, j+1)
			lexIntoDepth(src[j+2:end], out, literals, depth+1)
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
	if end, ok := scanBalanced(src, open, false); ok {
		return end - 1
	}
	return len(src)
}

// scanBalanced scans one balanced construct starting at i
// — a template literal (template=true, i at the backtick)
// or a brace group (i at the '{') — in a single linear
// pass with an explicit stack, honouring strings, nested
// templates, comments and regex literals. It returns the
// index just past the matching close. The recursive
// rescan it replaces was exponential on nested template
// interpolations.
func scanBalanced(src string, i int, template bool) (int, bool) {
	type frame struct {
		template bool
		depth    int // brace depth inside a code frame
	}
	stack := []frame{{template: template}}
	prevSignificant := byte(0)
	prevWord := ""
	i++ // past the opening backtick or '{'
	if !template {
		stack[0].depth = 1
	}
	for i < len(src) {
		top := &stack[len(stack)-1]
		c := src[i]
		if top.template {
			switch {
			case c == '\\':
				i += 2
			case c == '`':
				stack = stack[:len(stack)-1]
				i++
				if len(stack) == 0 {
					return i, true
				}
				prevSignificant, prevWord = '"', ""
			case c == '$' && i+1 < len(src) && src[i+1] == '{':
				stack = append(stack, frame{depth: 1})
				prevSignificant, prevWord = 0, ""
				i += 2
			default:
				i++
			}
			continue
		}
		switch {
		case c == '\'' || c == '"':
			_, next := scanQuoted(src, i)
			i = next
			prevSignificant, prevWord = '"', ""
		case c == '`':
			stack = append(stack, frame{template: true})
			i++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			if end := strings.Index(src[i+2:], "*/"); end < 0 {
				return len(src), false
			} else {
				i += 2 + end + 2
			}
		case c == '/' && regexAllowed(prevSignificant, prevWord):
			i = scanRegex(src, i)
			prevSignificant, prevWord = '0', ""
		case c == '{':
			top.depth++
			prevSignificant, prevWord = c, ""
			i++
		case c == '}':
			top.depth--
			i++
			if top.depth == 0 {
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					return i, true
				}
				// Back in the enclosing template.
			} else {
				prevSignificant, prevWord = c, ""
			}
		default:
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
	return len(src), false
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
