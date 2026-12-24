package clipboardguard

import (
	"html"
	"net/url"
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
// inline event-handler attributes; a body that is not HTML
// is one script), comments are blanked, string/template
// literals become placeholders with decoded values in a
// table, regex literals are skipped, unicode whitespace is
// folded, and bracket member access / optional chaining
// are normalised to dot form. Code quoted in comments,
// strings or prose therefore neither flags nor hides a
// real call, and escape-spelled identifiers still match.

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
	var names []string
	for attr := range attrs {
		if eventHandlerAttrs[attr] {
			names = append(names, attr)
		}
	}
	if len(names) > 1 {
		sort.Strings(names)
	}
	for _, attr := range names {
		out = append(out, attrs[attr])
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
	out.Grow(len(src))
	var literals []string
	lexInto(src, 0, &out, &literals, 0, false)
	code := out.String()
	// Each normalisation pass is gated on its marker:
	// running three regexp ReplaceAll scans over every
	// body, marker or not, dominated lexing on large
	// benign snippets.
	if strings.Contains(code, "?.") {
		code = normalizeOptionalChain(code)
	}
	if strings.Contains(code, "[") && strings.Contains(code, "\x01") {
		code = normalizeBracketMembers(code, literals)
	}
	return stripRedundantParens(code), literals
}

// normalizeBracketMembers folds bracket member access
// with a literal name (['copy'], ['clip' + 'board']) to
// dot form in one pass. A bracketed literal that is not
// a plain identifier is left exactly as written, and
// consumes to its closing bracket, as the regexp
// ReplaceAllFunc this replaces did.
func normalizeBracketMembers(code string, literals []string) string {
	var out strings.Builder
	out.Grow(len(code))
	for i := 0; i < len(code); {
		j := strings.IndexByte(code[i:], '[')
		if j < 0 {
			out.WriteString(code[i:])
			break
		}
		j += i
		out.WriteString(code[i:j])
		end, name, ok := matchBracketMember(code, j, literals)
		if !ok {
			out.WriteByte('[')
			i = j + 1
			continue
		}
		if isIdentName(name) {
			out.WriteByte('.')
			out.WriteString(name)
		} else {
			out.WriteString(code[j:end])
		}
		i = end
	}
	return out.String()
}

// matchBracketMember parses
// \[\s*placeholder(\s*\+?\s*placeholder)*\s*\] at i,
// returning the match end and the concatenated literal.
func matchBracketMember(code string, i int, literals []string) (int, string, bool) {
	j := skipRegexSpace(code, i+1)
	end, ok := matchPlaceholder(code, j)
	if !ok {
		return 0, "", false
	}
	name, valid := placeholderLiteral(literals, code[j+1:end-1])
	for {
		k := skipRegexSpace(code, end)
		if k < len(code) && code[k] == '+' {
			k = skipRegexSpace(code, k+1)
		}
		next, ok := matchPlaceholder(code, k)
		if !ok {
			break
		}
		part, partValid := placeholderLiteral(literals, code[k+1:next-1])
		name += part
		valid = valid && partValid
		end = next
	}
	k := skipRegexSpace(code, end)
	if k >= len(code) || code[k] != ']' {
		return 0, "", false
	}
	if !valid {
		name = "\x00" // not an identifier: left as written
	}
	return k + 1, name, true
}

// placeholderLiteral resolves a placeholder index,
// reporting whether it is in range.
func placeholderLiteral(literals []string, idx string) (string, bool) {
	n, err := strconv.Atoi(idx)
	if err != nil || n < 0 || n >= len(literals) {
		return "", false
	}
	return literals[n], true
}

// isIdentName reports whether name is a plain ASCII
// identifier.
func isIdentName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' ||
			i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// normalizeOptionalChain folds optional chaining to dot
// form in one pass, exactly as the previous three
// replacements did in sequence: "?.[" becomes "[",
// "?." + "(" becomes "(", and "?." + optional space +
// identifier-start/'[' becomes "." + that character.
// Any other "?." is left alone — except that a "["
// produced by the first replacement can complete a
// preceding "?." for the third ("?. ?.[" folds to
// ".["), which the suffix check below reproduces.
func normalizeOptionalChain(code string) string {
	out := make([]byte, 0, len(code))
	for i := 0; i < len(code); {
		j := strings.Index(code[i:], "?.")
		if j < 0 {
			out = append(out, code[i:]...)
			break
		}
		j += i
		out = append(out, code[i:j]...)
		rest := j + 2
		switch {
		case rest < len(code) && code[rest] == '[':
			// A preceding "?." plus spaces folds with
			// this bracket, as the sequential passes did.
			k := len(out)
			for k > 0 && isRegexSpace(out[k-1]) {
				k--
			}
			if k >= 2 && out[k-2] == '?' && out[k-1] == '.' {
				out = append(out[:k-2], '.') // keep the dot, drop '?' and spaces
			}
			out = append(out, '[')
			i = rest + 1
		case rest < len(code) && code[rest] == '(':
			out = append(out, '(')
			i = rest + 1
		default:
			k := rest
			for k < len(code) && isRegexSpace(code[k]) {
				k++
			}
			if k < len(code) && (code[k] == '[' || code[k] == '_' || code[k] == '$' ||
				code[k] >= 'a' && code[k] <= 'z' || code[k] >= 'A' && code[k] <= 'Z') {
				out = append(out, '.', code[k])
				i = k + 1
			} else {
				out = append(out, '?', '.')
				i = rest
			}
		}
	}
	return string(out)
}

// stripRedundantParens removes parentheses around a pure
// member chain — (navigator.clipboard).writeText(x),
// ((navigator).contacts).select(y), (document).cookie,
// 'contacts' in (navigator) — which are the same
// references to a browser. A '(' glued to a preceding
// identifier, ')' or ']' is a call/index argument list,
// not grouping, and is kept: foo(navigator).clipboard
// reads a property of foo's result. Passes are capped
// so pathological nesting stays linear-ish; each pass
// unwraps one layer. The chain match is parsed manually
// (the regexp version allocated a submatch slice per
// parenthesised chain per pass).
func stripRedundantParens(code string) string {
	if !strings.Contains(code, "(") {
		return code
	}
	for pass := 0; pass < 16; pass++ {
		var out strings.Builder
		last, changed := 0, false
		for i := 0; i < len(code); {
			if code[i] != '(' {
				i++
				continue
			}
			end, innerStart, innerEnd, ok := matchParenChain(code, i)
			if !ok {
				i++
				continue
			}
			// A matched chain consumes to its end for
			// this pass whether or not it unwraps,
			// exactly as the regexp FindAll did.
			if i == 0 || !(isIdentByte(code[i-1]) || code[i-1] == ')' ||
				code[i-1] == ']' || code[i-1] == 0x02) {
				if !changed {
					out.Grow(len(code))
					changed = true
				}
				out.WriteString(code[last:i])
				out.WriteString(code[innerStart:innerEnd])
				last = end
			}
			i = end
		}
		if !changed {
			return code
		}
		out.WriteString(code[last:])
		code = out.String()
	}
	return code
}

// matchParenChain parses `\(\s*chain\s*\)` at i, where
// chain is ident(\s*\.\s*ident)*. It returns the match
// end and the chain's span.
func matchParenChain(code string, i int) (end, innerStart, innerEnd int, ok bool) {
	j := skipRegexSpace(code, i+1)
	innerStart = j
	j, ok = scanIdent(code, j)
	if !ok {
		return 0, 0, 0, false
	}
	innerEnd = j
	for {
		k := skipRegexSpace(code, j)
		if k < len(code) && code[k] == '.' {
			m := skipRegexSpace(code, k+1)
			if m, ok = scanIdent(code, m); ok {
				j, innerEnd = m, m
				continue
			}
			return 0, 0, 0, false
		}
		if k < len(code) && code[k] == ')' {
			return k + 1, innerStart, innerEnd, true
		}
		return 0, 0, 0, false
	}
}

// scanIdent scans [A-Za-z_$][A-Za-z0-9_$]* at i.
func scanIdent(code string, i int) (int, bool) {
	if i >= len(code) || !(code[i] >= 'a' && code[i] <= 'z' ||
		code[i] >= 'A' && code[i] <= 'Z' || code[i] == '_' || code[i] == '$') {
		return i, false
	}
	for i++; i < len(code) && isIdentByte(code[i]); i++ {
	}
	return i, true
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
	// The tracked word is capped at 16 bytes: only
	// keyword comparison reads it, and an uncapped
	// append makes a huge identifier quadratic. A
	// fixed buffer avoids an allocation per character.
	var prevWordBuf [16]byte
	prevWordLen := 0
	afterDot := false
	lineStart := true
	braceDepth := 0
	emitLiteral := func(value string) {
		var num [20]byte
		out.WriteByte('\x01')
		out.Write(strconv.AppendInt(num[:0], int64(len(*literals)), 10))
		out.WriteByte('\x02')
		*literals = append(*literals, value)
		prevSignificant = '"'
		prevWordLen = 0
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
			prevWordLen = 0
		case lineStart && strings.HasPrefix(src[i:], "-->"):
			// Annex B HTML-like close comment, only at
			// the start of a line (else it is -- >).
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			prevWordLen = 0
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
		case c == '/' && (regexAllowed(prevSignificant) || regexAfterKeyword(string(prevWordBuf[:prevWordLen]))):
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
					prevWordLen = 0
				}
			} else {
				out.WriteString(src[i : i+size])
				prevSignificant = 'a'
				prevWordLen = 0
				lineStart = false
			}
			i += size
		case isIdentByte(c):
			// Identifier run as one chunk: the per-byte
			// loop allocated a string per character for
			// the tracked word.
			j := i + 1
			for j < len(src) && isIdentByte(src[j]) {
				j++
			}
			out.WriteString(src[i:j])
			if !afterDot && prevWordLen < len(prevWordBuf) {
				prevWordLen += copy(prevWordBuf[prevWordLen:], src[i:j])
			}
			prevSignificant = src[j-1]
			lineStart = false
			i = j
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			// Blank run: no lexer state changes.
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' ||
				src[j] == '\f' || src[j] == '\v') {
				j++
			}
			out.WriteString(src[i:j])
			i = j
		default:
			out.WriteByte(c)
			if c == '{' {
				braceDepth++
			} else if c == '}' && braceDepth > 0 {
				braceDepth--
			}
			if c == '\n' || c == '\r' {
				lineStart = true
				prevWordLen = 0
			} else if !isHTMLSpace(c) && c != '\v' {
				prevSignificant = c
				prevWordLen = 0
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
	specials := "'\\\n"
	if quote == '"' {
		specials = "\"\\\n"
	}
	// Fast path: no escape or newline before the close
	// quote — the value is the raw substring.
	rest := src[i+1:]
	if k := strings.IndexAny(rest, specials); k >= 0 && rest[k] == quote {
		return rest[:k], i + 1 + k + 1
	}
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
		// Plain chunk up to the next special byte.
		k := strings.IndexAny(src[j:], specials)
		if k < 0 {
			value.WriteString(src[j:])
			j = len(src)
		} else if k == 0 {
			value.WriteByte(c) // trailing backslash at end
			j++
		} else {
			value.WriteString(src[j : j+k])
			j += k
		}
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
	// Fast path: plain template with no escape or
	// interpolation — the value is the raw substring.
	rest := src[i+1:]
	if k := strings.IndexAny(rest, "`\\$"); k >= 0 && rest[k] == '`' {
		emitLiteral(rest[:k])
		return i + 1 + k + 1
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
		// Plain chunk up to the next special byte.
		k := strings.IndexAny(src[j:], "`\\$")
		if k < 0 {
			value.WriteString(src[j:])
			j = len(src)
		} else if k == 0 {
			value.WriteByte(c) // lone '$' or trailing backslash
			j++
		} else {
			value.WriteString(src[j : j+k])
			j += k
		}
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
