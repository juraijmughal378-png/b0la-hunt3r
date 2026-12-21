package workerguard

import (
	"html"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// Executable JS surface (wave 62, sibling-guard pattern):
// only script elements with a JS type and no src, inline
// event-handler attributes, javascript: URLs and iframe
// srcdoc documents are scanned. Worker text quoted in
// prose, a template, textarea, title, style, noscript, a
// JSON script block or a src script's inline body never
// runs as served and must not flag loud.

// snippetsFor returns the executable JS snippets of one
// recorded response. A recorded Content-Type decides the
// surface when present; otherwise markup anywhere means
// HTML and a body without markup is one script.
func snippetsFor(ex models.Exchange, body string) []string {
	ct := ""
	for _, h := range ex.ResponseHeaders {
		if strings.EqualFold(h.Name, "content-type") && h.Present {
			ct = strings.ToLower(h.Value)
			break
		}
	}
	switch {
	case strings.Contains(ct, "json"):
		return nil // worker text in JSON is data, not code
	case strings.Contains(ct, "text/plain") ||
		strings.Contains(ct, "text/css"):
		return nil // prose/styles, not code
	case strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript"):
		return []string{body}
	case strings.Contains(ct, "html"):
		return extractJSAt(body, 0)
	}
	if hasMarkup(body) {
		return extractJSAt(body, 0)
	}
	return []string{body}
}

var markupTags = []string{
	"<script", "<template", "<textarea", "<title", "<style",
	"<noscript", "<iframe", "<html", "<head", "<body", "<div",
	"<span", "<p>", "<p ", "<a ", "<button", "<form", "<input",
	"<svg", "<math", "<xmp", "<plaintext", "<!--", "<!doctype",
}

func hasMarkup(body string) bool {
	lower := strings.ToLower(body)
	for _, tag := range markupTags {
		if strings.Contains(lower, tag) {
			return true
		}
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	return strings.HasPrefix(trimmed, "<")
}

func extractJSAt(body string, depth int) []string {
	lower := asciiLower(body)
	var out []string
	sawTag := false
	sawDoctype := false
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i+4:]
			if strings.HasPrefix(rest, ">") || strings.HasPrefix(rest, "->") {
				i += 4 + strings.IndexByte(rest, '>') + 1
				continue
			}
			end := strings.Index(rest, "-->")
			if alt := strings.Index(rest, "--!>"); alt >= 0 && (end < 0 || alt < end) {
				end = alt
			}
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		if strings.HasPrefix(body[i:], "<![CDATA[") {
			// Foreign-content CDATA: quoted markup is text.
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				break
			}
			i += 9 + end + 3
			continue
		}
		if i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?') {
			// Doctype or bogus comment (<?...>, <!...>
			// in HTML content): browsers skip to the
			// first >, so markup spelled inside is
			// inert text.
			if strings.HasPrefix(lower[i:], "<!doctype") {
				sawDoctype = true
			}
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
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
		sawTag = true
		attrs := parseAttrs(body[k:end])
		if name == "script" && !isClose {
			for _, attr := range sortedAttrNames(attrs) {
				if eventHandlerAttrs[attr] {
					out = append(out, attrs[attr])
				}
			}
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
		// Only real event-handler content attributes on
		// opening tags are executable; lookalikes (once=,
		// onbanana=) and attributes on close tags are
		// inert. Sorted for determinism.
		for _, attr := range sortedAttrNames(attrs) {
			if !isClose && eventHandlerAttrs[attr] {
				out = append(out, attrs[attr])
			}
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
	if !sawTag && !sawDoctype {
		// No markup at all (bare JS, or comments only):
		// the body itself is the script.
		return []string{body}
	}
	return out
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length and indices (strings.ToLower can change the
// length of some unicode runes, which would shift every
// index taken from the lowered copy).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func sortedAttrNames(attrs map[string]string) []string {
	names := make([]string, 0, len(attrs))
	for attr := range attrs {
		names = append(names, attr)
	}
	sort.Strings(names)
	return names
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
		if i == start {
			i++ // stray punctuation (e.g. '>'): always progress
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
