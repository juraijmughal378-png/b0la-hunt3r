package cachestorageguard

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
	// Bracket member access with one literal, or several
	// concatenated/interpolated literals: ['op'+'en'],
	// [`op${'en'}`].
	bracketMemberRe = regexp.MustCompile("\\[\\s*((?:\x01[0-9]+\x02\\s*\\+?\\s*)+)\\]")
	placeholderRe   = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalChainRe = regexp.MustCompile(`\?\.\s*([A-Za-z_$])`)
	optionalCallRe  = regexp.MustCompile(`\?\.\(`)
	optionalIndexRe = regexp.MustCompile(`\?\.\s*\[`)
	identRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// extractJS returns the executable JS snippets in a body.
// A recorded content type decides HTML vs script when
// present; otherwise markup anywhere in the body makes
// it HTML (prose before the first tag stays prose) and
// a body with no markup is one script.
func extractJS(body, contentType string) []string {
	return extractJSDepth(body, contentType, 0)
}

func extractJSDepth(body, contentType string, depth int) []string {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") ||
		strings.Contains(ct, "jscript") {
		return []string{body}
	}
	// A recorded non-HTML, non-script type (text/plain,
	// application/json, …) is not an executable document:
	// a script quoted in it never runs. SVG/XHTML do run
	// script when navigated to, so they extract as HTML.
	if essence := strings.TrimSpace(strings.Split(ct, ";")[0]); essence != "" &&
		!strings.Contains(essence, "html") &&
		!strings.Contains(essence, "svg") {
		return nil
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	lowerBody := asciiLower(body)
	if !strings.Contains(ct, "html") && !strings.HasPrefix(trimmed, "<") &&
		!strings.Contains(lowerBody, "<script") &&
		!strings.Contains(lowerBody, "</") &&
		!strings.Contains(lowerBody, "<!--") &&
		!strings.Contains(lowerBody, "<!doctype") {
		return []string{body}
	}
	lower := asciiLower(body)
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
			if eventHandlerAttrs[attr] {
				out = append(out, value)
			}
			// javascript: URLs execute on activation;
			// an iframe srcdoc is a nested document
			// whose scripts run as served.
			switch attr {
			case "href", "xlink:href", "action", "formaction":
				if code, ok := javascriptURL(value); ok {
					out = append(out, code)
				}
			case "src":
				if name == "iframe" || name == "frame" {
					if code, ok := javascriptURL(value); ok {
						out = append(out, code)
					}
				}
			case "srcdoc":
				// Markup only: plain srcdoc text is a
				// text node, not a script body. Depth
				// is bounded against nested srcdocs.
				if depth < 8 &&
					strings.HasPrefix(strings.TrimSpace(value), "<") {
					out = append(out, extractJSDepth(value, "text/html", depth+1)...)
				}
			}
		}
		i = end + 1
		if body[i-1] == '>' && name == "plaintext" {
			break
		}
		if rawTextElements[name] && (i < 2 || body[i-2] != '/') {
			// Raw-text/template content is not markup:
			// a script quoted inside it never runs.
			close := rawTextClose(lower, i, name)
			if close < 0 {
				break
			}
			gt := strings.IndexByte(body[close:], '>')
			if gt < 0 {
				break
			}
			i = close + gt + 1
		}
	}
	if !sawMarkup && !strings.Contains(ct, "html") &&
		!strings.Contains(lowerBody, "<script") &&
		!strings.Contains(lowerBody, "</") &&
		!strings.Contains(lowerBody, "<!--") &&
		!strings.Contains(lowerBody, "<!doctype") {
		return []string{body}
	}
	return out
}

// javascriptURL returns the code of a javascript: URL:
// tab/LF/CR are removed everywhere by URL parsing and
// leading C0/space is trimmed, so disguised schemes
// still execute; the code is percent-decoded.
func javascriptURL(value string) (string, bool) {
	value = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(value)
	value = strings.TrimLeft(value, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"+
		"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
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
	lexInto(src, &out, &literals)
	code := out.String()
	code = optionalCallRe.ReplaceAllString(code, "(")
	code = optionalIndexRe.ReplaceAllString(code, "[")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketMemberRe.FindStringSubmatch(m)
		name := ""
		for _, idx := range placeholderRe.FindAllStringSubmatch(sub[1], -1) {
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

func lexInto(src string, out *strings.Builder, literals *[]string) {
	prevSignificant := byte(0)
	prevWord := ""
	emitLiteral := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
		*literals = append(*literals, value)
		prevSignificant = '"'
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' && src[i] != '\r' &&
				!strings.HasPrefix(src[i:], "\u2028") &&
				!strings.HasPrefix(src[i:], "\u2029") {
				i++
			}
			out.WriteByte(' ')
			prevWord = ""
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
		case c == '/' && regexAllowed(prevSignificant, prevWord):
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
			} else {
				out.WriteString(src[i : i+size])
				prevSignificant = 'a'
			}
			i += size
		default:
			out.WriteByte(c)
			if !isHTMLSpace(c) && c != '\v' {
				prevSignificant = c
			}
			if isIdentByte(c) {
				prevWord += string(c)
			} else if !isHTMLSpace(c) {
				prevWord = ""
			}
			i++
		}
	}
}

func regexAllowed(prev byte, prevWord string) bool {
	switch prevWord {
	case "return", "typeof", "case", "delete", "void", "in",
		"of", "new", "yield", "await", "else", "do":
		return true
	}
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

// rawTextElements carry text, not markup: a script
// quoted inside one never runs. Template content is
// inert until cloned; noscript content is text when
// scripting is enabled.
var rawTextElements = map[string]bool{
	"style": true, "textarea": true, "title": true,
	"xmp": true, "noscript": true, "template": true,
	"iframe": true, "noembed": true, "noframes": true,
}

// rawTextClose finds the matching close tag for a
// raw-text element, honouring nested template elements.
func rawTextClose(lower string, from int, name string) int {
	depth := 1
	for from < len(lower) {
		close := strings.Index(lower[from:], "</"+name)
		if close < 0 {
			return -1
		}
		close += from
		after := close + 2 + len(name)
		if after < len(lower) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			from = after
			continue
		}
		if name == "template" {
			depth += strings.Count(lower[from:close], "<template")
			depth--
			if depth > 0 {
				gt := strings.IndexByte(lower[close:], '>')
				if gt < 0 {
					return -1
				}
				from = close + gt + 1
				continue
			}
		}
		return close
	}
	return -1
}

// eventHandlerAttrs are the standard inline event
// handler content attributes; an unknown on* attribute
// (once=, oncustom=) registers nothing in a browser.
var eventHandlerAttrs = map[string]bool{
	"onabort": true, "onafterprint": true, "onanimationend": true,
	"onanimationiteration": true, "onanimationstart": true,
	"onauxclick": true, "onbeforeinput": true, "onbeforeprint": true,
	"onbeforeunload": true, "onblur": true, "oncancel": true,
	"oncanplay": true, "oncanplaythrough": true, "onchange": true,
	"onclick": true, "onclose": true, "oncontextmenu": true,
	"oncopy": true, "oncuechange": true, "oncut": true,
	"ondblclick": true, "ondrag": true, "ondragend": true,
	"ondragenter": true, "ondragleave": true, "ondragover": true,
	"ondragstart": true, "ondrop": true, "ondurationchange": true,
	"onemptied": true, "onended": true, "onerror": true,
	"onfocus": true, "onfocusin": true, "onfocusout": true,
	"onformdata": true, "ongotpointercapture": true, "onhashchange": true,
	"oninput": true, "oninvalid": true, "onkeydown": true,
	"onkeypress": true, "onkeyup": true, "onlanguagechange": true,
	"onload": true, "onloadeddata": true, "onloadedmetadata": true,
	"onloadstart": true, "onlostpointercapture": true, "onmessage": true,
	"onmousedown": true, "onmouseenter": true, "onmouseleave": true,
	"onmousemove": true, "onmouseout": true, "onmouseover": true,
	"onmouseup": true, "onoffline": true, "ononline": true,
	"onpagehide": true, "onpageshow": true, "onpaste": true,
	"onpause": true, "onplay": true, "onplaying": true,
	"onpointercancel": true, "onpointerdown": true, "onpointerenter": true,
	"onpointerleave": true, "onpointermove": true, "onpointerout": true,
	"onpointerover": true, "onpointerup": true, "onpopstate": true,
	"onprogress": true, "onratechange": true, "onreset": true,
	"onresize": true, "onscroll": true, "onsearch": true,
	"onseeked": true, "onseeking": true, "onselect": true,
	"onslotchange": true, "onstalled": true, "onsubmit": true,
	"onsuspend": true, "ontimeupdate": true, "ontoggle": true,
	"ontouchcancel": true, "ontouchend": true, "ontouchmove": true,
	"ontouchstart": true, "ontransitionend": true, "onunhandledrejection": true,
	"onunload": true, "onvolumechange": true, "onwaiting": true,
	"onwheel": true,
	// SVG animation and other executable handler
	// attributes (2026-12-28 review).
	"onbegin": true, "onend": true, "onrepeat": true,
	"onanimationcancel": true, "onbeforetoggle": true, "onscrollend": true,
	"onselectionchange": true, "ontransitioncancel": true, "ontransitionrun": true,
	"ontransitionstart": true,
}

// asciiLower lower-cases ASCII letters only, preserving
// byte offsets in bodies with invalid UTF-8 (where
// strings.ToLower would substitute U+FFFD and shift
// every index after it).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
