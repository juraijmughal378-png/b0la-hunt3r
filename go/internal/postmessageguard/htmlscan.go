package postmessageguard

import (
	"html"
	"strings"
)

// extractJS returns the executable JS snippets in a body
// (script elements with a JS type and no src, plus inline
// event-handler attributes, in source order) and whether
// a body/frameset onmessage content attribute registers a
// window message listener. A body that is not HTML is one
// script. Prose, raw-text/RCDATA content
// (textarea/title/style/xmp/...), template and noscript
// content, non-JS script types, the inert inline body of
// a src script, and non-handler attributes are never
// scanned, so postMessage text spelled there cannot flag.
// This mirrors the sibling guards' HTML surface
// (eventsourceguard/htmlscan.go), with the onmessage
// attribute special-cased: it is a window handler only on
// body/frameset, and its handler code is scanned for
// origin checks and sends like any other snippet.
func extractJS(body string) (snippets []string, onmessageListener bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if !strings.HasPrefix(trimmed, "<") {
		return []string{body}, false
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
			// parser. onmessage runs only as a window
			// handler on body/frameset; anywhere else
			// it is inert data and its text is not
			// scanned either.
			for _, attr := range attrs {
				if attr.name == "onmessage" {
					if name == "body" || name == "frameset" {
						onmessageListener = true
						out = append(out, attr.value)
					}
					continue
				}
				if isEventHandlerAttr(attr.name) {
					out = append(out, attr.value)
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
			if _, hasSrc := attrValue(attrs, "src"); !hasSrc {
				typ, _ := attrValue(attrs, "type")
				if executableScriptType(typ) {
					out = append(out, content)
				}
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
		return []string{body}, false
	}
	return out, onmessageListener
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length and indices (strings.ToLower can change
// the length of some unicode runes, which would shift
// every index taken from the lowered copy).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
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
// One linear pass: a body of nested <template> cannot
// make it quadratic.
func skipInertContent(body, lower string, i int, name string) int {
	if name == "plaintext" {
		return len(body)
	}
	if name != "template" {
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
			gt := strings.IndexByte(body[close:], '>')
			if gt < 0 {
				return len(body)
			}
			return close + gt + 1
		}
		return i
	}
	depth := 1
	for i < len(body) {
		j := strings.IndexByte(lower[i:], '<')
		if j < 0 {
			return len(body)
		}
		i += j
		rest := lower[i:]
		var tagLen int
		closing := false
		switch {
		case strings.HasPrefix(rest, "</template"):
			tagLen, closing = len("</template"), true
		case strings.HasPrefix(rest, "<template"):
			tagLen = len("<template")
		default:
			i++
			continue
		}
		after := i + tagLen
		if after < len(lower) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			i = after
			continue
		}
		gt := strings.IndexByte(body[i:], '>')
		if gt < 0 {
			return len(body)
		}
		i += gt + 1
		if closing {
			depth--
			if depth == 0 {
				return i
			}
		} else {
			depth++
		}
	}
	return i
}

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
	"oncontextlost": true, "oncontextmenu": true,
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
	"onlostpointercapture": true, "onmessageerror": true,
	"onmousedown": true, "onmouseenter": true,
	"onmouseleave": true, "onmousemove": true,
	"onmouseout": true, "onmouseover": true,
	"onmouseup": true, "onoffline": true, "ononline": true,
	"onpagehide": true, "onpageshow": true, "onpaste": true,
	"onpause": true, "onplay": true, "onplaying": true,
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

type htmlAttr struct {
	name  string
	value string
}

// parseAttrs tokenises a tag's attribute text in source
// order: exact names (lower-cased, first duplicate wins),
// quoted values consumed whole and entity-decoded.
func parseAttrs(s string) []htmlAttr {
	var attrs []htmlAttr
	seen := map[string]bool{}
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
		if name != "" && !seen[name] {
			seen[name] = true
			attrs = append(attrs, htmlAttr{name, html.UnescapeString(value)})
		}
	}
	return attrs
}

func attrValue(attrs []htmlAttr, name string) (string, bool) {
	for _, attr := range attrs {
		if attr.name == name {
			return attr.value, true
		}
	}
	return "", false
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
