package deviceguard

import (
	"html"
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
// scanned (script elements with a JS type and no src,
// inline event-handler attributes, javascript: URLs and
// iframe srcdoc documents; a body that is not HTML
// is one script), comments are blanked, string/template
// literals become placeholders with decoded values in a
// table, regex literals are skipped, unicode whitespace is
// folded, and bracket member access / optional chaining
// are normalised to dot form. Code quoted in comments,
// strings or prose therefore neither flags nor hides a
// real call, and escape-spelled identifiers still match.

var (
	// A computed member name built only from literals:
	// ['blue'+'tooth'], [('bluetooth')], ['blue'+('tooth')]
	// and template interpolation [`blue${'tooth'}`] (adjacent
	// placeholders) all fold to one dot member.
	bracketMemberRe = regexp.MustCompile(
		"\\[\\s*\\(*\\s*(\x01[0-9]+\x02(?:\\s*\\+?\\s*\\(*\\s*\x01[0-9]+\x02\\s*\\)*)*)\\s*\\)*\\s*\\]")
	placeholderScanRe = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalBracketRe = regexp.MustCompile(`\?\.\s*\[`)
	optionalChainRe   = regexp.MustCompile(`\?\.\s*([A-Za-z_$])`)
	optionalCallRe    = regexp.MustCompile(`\?\.\(`)
	identRe           = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// extractJS returns the executable JS snippets in a body.
func extractJS(body string) []string { return extractJSAt(body, 0) }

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
			// Abrupt closings <!--> and <!---> are complete
			// comments; --!> also closes one. An
			// unterminated comment swallows the rest.
			rest := body[i+4:]
			sawMarkup = true
			switch {
			case strings.HasPrefix(rest, ">"):
				i += 5
			case strings.HasPrefix(rest, "->"):
				i += 6
			default:
				end := strings.Index(rest, "-->")
				if bang := strings.Index(rest, "--!>"); bang >= 0 &&
					(end < 0 || bang < end) {
					i += 4 + bang + 4
					continue
				}
				if end < 0 {
					i = len(body)
					continue
				}
				i += 4 + end + 3
			}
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
			// Sorted for deterministic snippet order.
			names := make([]string, 0, len(attrs))
			for attr := range attrs {
				// ononline/onoffline are window
				// handlers: only body/frameset
				// carry them.
				if isEventHandlerAttr(attr) &&
					!((attr == "ononline" || attr == "onoffline") &&
						name != "body" && name != "frameset") {
					names = append(names, attr)
				}
			}
			sort.Strings(names)
			for _, attr := range names {
				out = append(out, attrs[attr])
			}
			// javascript: URLs execute on activation
			// for links, forms, submit buttons and
			// frames (not e.g. a div href).
			for _, attr := range []string{"href", "xlink:href", "action", "formaction", "src"} {
				if value, ok := attrs[attr]; ok && javascriptURLAttr(name, attr) {
					if code, ok := javascriptURLCode(value); ok {
						out = append(out, code)
					}
				}
			}
			// An iframe srcdoc is an inline document;
			// a sandbox without allow-scripts keeps
			// it inert. Depth-bounded recursion.
			if name == "iframe" && depth < 8 {
				if srcdoc, ok := attrs["srcdoc"]; ok && srcdocScriptsAllowed(attrs) {
					out = append(out, extractJSAt(srcdoc, depth+1)...)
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

// tagEnd returns the index of the > ending the tag at i,
// quote-aware, or -1 if the tag is unterminated.
func tagEnd(body string, i int) int {
	var quote byte
	for end := i; end < len(body); end++ {
		c := body[end]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			return end
		}
	}
	return -1
}

// skipInertContent returns the index just past the
// matching close tag for inert content starting at i
// (template nesting counted; plaintext runs to EOF).
// It walks the content once, so deeply nested templates
// stay linear rather than rescanning for each close.
func skipInertContent(body, lower string, i int, name string) int {
	if name == "plaintext" {
		return len(body)
	}
	if name != "template" {
		// Raw-text/RCDATA: only the appropriate end
		// tag closes it; everything else is text.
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
			if end := tagEnd(body, close); end >= 0 {
				return end + 1
			}
			return len(body)
		}
		return len(body)
	}
	// Template content is parsed as markup but never
	// runs. Walk its tags once: nested templates deepen,
	// and a </template> spelled inside a comment, a
	// quoted attribute, a script or another inert
	// element does not close the outer template.
	depth := 1
	for i < len(body) {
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
			if i+1 < len(body) && (body[i+1] == '!' ||
				body[i+1] == '?' || body[i+1] == '/') {
				gt := strings.IndexByte(body[i:], '>')
				if gt < 0 {
					return len(body)
				}
				i += gt + 1
				continue
			}
			i++
			continue
		}
		tname := lower[start:k]
		end := tagEnd(body, i)
		if end < 0 {
			return len(body)
		}
		i = end + 1
		if closing {
			if tname == "template" {
				depth--
				if depth == 0 {
					return i
				}
			}
			continue
		}
		switch {
		case tname == "template":
			depth++
		case tname == "plaintext":
			return len(body)
		case tname == "script":
			close := scriptClose(lower, i)
			if close < 0 {
				return len(body)
			}
			if gt := tagEnd(body, close); gt >= 0 {
				i = gt + 1
			} else {
				return len(body)
			}
		case isInertContent(tname):
			i = skipInertContent(body, lower, i, tname)
		}
	}
	return len(body)
}

// isEventHandlerAttr reports whether attr is a real HTML
// event-handler content attribute name (lower-cased by
// parseAttrs). Anything else starting with "on" is inert
// data, however handler-shaped its value looks.
func isEventHandlerAttr(attr string) bool {
	return eventHandlerAttrs[attr]
}

// javascriptURLAttr reports whether this element/attribute
// pair runs a javascript: URL.
func javascriptURLAttr(tag, attr string) bool {
	switch attr {
	case "href", "xlink:href":
		return tag == "a" || tag == "area"
	case "action":
		return tag == "form"
	case "formaction":
		return tag == "button" || tag == "input"
	case "src":
		return tag == "iframe" || tag == "frame"
	}
	return false
}

// javascriptURLCode extracts the code of a javascript: URL
// as a browser reads it: tab/LF/CR stripped anywhere,
// leading C0/space trimmed, scheme case-insensitive, and
// the remainder percent-decoded before execution.
func javascriptURLCode(value string) (string, bool) {
	value = wsStripReplacer.Replace(value)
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

// srcdocScriptsAllowed reports whether an iframe's sandbox
// (if any) permits scripts in its srcdoc.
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
	"onwheel":    true,
	"onactivate": true, "onbegin": true,
	"ondevicemotion": true, "ondeviceorientation": true,
	"ondeviceorientationabsolute": true, "onend": true,
	"onfreeze": true, "ongamepadconnected": true,
	"ongamepaddisconnected": true, "onmousewheel": true,
	"onpagereveal": true, "onpageswap": true,
	"onrepeat": true, "onresume": true,
	"onscrollsnapchange": true, "onscrollsnapchanging": true,
	"onselectionchange": true, "onselectstart": true,
	"onvisibilitychange": true, "onbeforexrselect": true,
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
	lexInto(src, &out, &literals, 0, false)
	code := out.String()
	code = optionalCallRe.ReplaceAllString(code, "(")
	// window?.['Name'] is window['Name']: drop the ?.
	// before the bracket so bracket normalisation
	// yields one dot, not two.
	code = optionalBracketRe.ReplaceAllString(code, "[")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	// Fold a literal-only computed member name (concat,
	// parenthesised or template-interpolated) to dot form.
	code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketMemberRe.FindStringSubmatch(m)
		var value strings.Builder
		for _, ph := range placeholderScanRe.FindAllStringSubmatch(sub[1], -1) {
			value.WriteString(literalValue(literals, ph[1]))
		}
		if !identRe.MatchString(value.String()) {
			return m
		}
		return "." + value.String()
	})
	return code, literals
}

// maxTemplateDepth bounds template-interpolation
// recursion depth in a recorded body. Past the cap the
// rest of the snippet is treated as one inert literal.
// Interpolations are lexed in place (no matching-brace
// pre-scan), so nesting stays linear, not exponential.
const maxTemplateDepth = 64

// lexInto lexes src into out and returns the bytes
// consumed. With stopBrace it stops just past the }
// closing a template interpolation, tracking nested
// braces in code (braces inside literals, comments
// and regexes are consumed by their scanners).
func lexInto(src string, out *strings.Builder, literals *[]string,
	depth int, stopBrace bool) int {
	braceDepth := 0
	prevSignificant := byte(0)
	// prevWord is the identifier immediately before the
	// cursor, so a regex literal after a keyword
	// (return /re/, typeof /re/) is not mistaken for
	// division and its contents scanned as code.
	prevWord := ""
	if depth == 0 && strings.HasPrefix(src, "#!") {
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
			i = scanTemplate(src, i, out, literals, emitLiteral, depth)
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
		case stopBrace && c == '{':
			braceDepth++
			out.WriteByte(c)
			prevSignificant = c
			prevWord = ""
			i++
		case stopBrace && c == '}':
			if braceDepth == 0 {
				return i + 1
			}
			braceDepth--
			out.WriteByte(c)
			prevSignificant = c
			prevWord = ""
			i++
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
	return len(src)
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

// scanTemplate handles a template literal: a plain one
// becomes one placeholder; interpolated expressions are
// real code and are lexed in place between placeholders.
func scanTemplate(src string, i int, out *strings.Builder,
	literals *[]string, emitLiteral func(string), depth int) int {
	var value strings.Builder
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == '`' {
			emitLiteral(value.String())
			return j + 1
		}
		if c == '$' && j+1 < len(src) && src[j+1] == '{' {
			if depth >= maxTemplateDepth {
				emitLiteral(value.String() + "\x00")
				return len(src)
			}
			emitLiteral(value.String())
			value.Reset()
			consumed := lexInto(src[j+2:], out, literals,
				depth+1, true)
			out.WriteByte(' ')
			j += 2 + consumed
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
	case '0', '1', '2', '3', '4', '5', '6', '7':
		// Legacy octal escape (sloppy-mode string):
		// '\164' is 't', '\102' is 'B'. A leading
		// 0-3 allows three digits, 4-7 allows two.
		max := 2
		if c <= '3' {
			max = 3
		}
		n, j := 0, i+1
		for j < len(src) && j < i+1+max && src[j] >= '0' && src[j] <= '7' {
			n = n*8 + int(src[j]-'0')
			j++
		}
		return string(rune(n)), j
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
