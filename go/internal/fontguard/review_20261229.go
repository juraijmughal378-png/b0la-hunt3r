package fontguard

import (
	"net/url"
	"strings"
)

// Review 2026-12-29 helpers: HTML inert-content and
// comment handling for style/link extraction, and
// browser host normalisation (percent-decoded hosts,
// punycode/unicode and fullwidth spellings of one host).

// commentEnd returns the index just past the HTML
// comment starting at body[i] (a "<!--"), or -1 when
// unterminated. Browsers also close a comment abruptly
// at <!--> and <!--->, and at the incorrect --!> close.
func commentEnd(body string, i int) int {
	rest := body[i+4:]
	if strings.HasPrefix(rest, ">") {
		return i + 5
	}
	if strings.HasPrefix(rest, "->") {
		return i + 6
	}
	end := strings.Index(rest, "-->")
	if bang := strings.Index(rest, "--!>"); bang >= 0 &&
		(end < 0 || bang < end) {
		return i + 4 + bang + 4
	}
	if end < 0 {
		return -1
	}
	return i + 4 + end + 3
}

// tagEnd returns the index of the > ending a tag whose
// attribute text starts at k, following the HTML
// attribute states: only a quote in before-value
// position opens a quoted value, so a quote inside an
// unquoted value (title=it's) or an attribute name is
// data and cannot swallow the rest of the tag (lane BH
// 2026-12-29).
func tagEnd(body string, k int) int {
	for i := k; i < len(body); {
		// Before attribute name.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return i
		}
		if body[i] == '/' {
			if i+1 < len(body) && body[i+1] == '>' {
				return i + 1
			}
			i++ // stray slash: reconsume before a name
			continue
		}
		// Attribute name; a leading = is part of it.
		if body[i] == '=' {
			i++
		}
		for i < len(body) && !isHTMLSpace(body[i]) &&
			body[i] != '/' && body[i] != '>' && body[i] != '=' {
			i++
		}
		// After attribute name.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) || body[i] != '=' {
			continue
		}
		i++
		// Before attribute value.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return i // missing value
		}
		if body[i] == '"' || body[i] == '\'' {
			q := body[i]
			i++
			for i < len(body) && body[i] != q {
				i++
			}
			if i < len(body) {
				i++
			}
			continue
		}
		// Unquoted value: quotes, = and / are data.
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
			i++
		}
	}
	return len(body)
}

// lowerASCII folds A-Z only, preserving byte length:
// HTML tag/attribute names fold ASCII case only, and
// strings.ToLower would rewrite a Kelvin sign (3 bytes)
// to k (1 byte) or invalid UTF-8 to U+FFFD, shifting
// every later index into the lowered copy (lane BH
// 2026-12-29).
func lowerASCII(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func isASCIIAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// scanTagName consumes a tag name at k: the caller has
// checked an ASCII letter first, and the name then runs
// until HTML whitespace, / or > — script.foo and a_foo
// are unknown elements, not script/a (lane BH).
func scanTagName(body string, k int) int {
	for k < len(body) && !isHTMLSpace(body[k]) &&
		body[k] != '/' && body[k] != '>' {
		k++
	}
	return k
}

// isInertContent names elements whose content a browser
// never parses as markup (raw text / RCDATA), plus
// template and noscript (scripting enabled) content.
// Style is handled by its callers.
func isInertContent(name string) bool {
	switch name {
	case "script", "textarea", "title", "xmp", "noembed",
		"noframes", "iframe", "template", "noscript",
		"plaintext":
		return true
	}
	return false
}

// inertClose finds the index of a real </name close tag
// (name followed by whitespace, / or >) at or after
// from, or -1.
func inertClose(lower string, from int, name string) int {
	for from < len(lower) {
		i := strings.Index(lower[from:], "</"+name)
		if i < 0 {
			return -1
		}
		i += from
		after := i + 2 + len(name)
		if after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
	return -1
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
		close := inertClose(lower, i, name)
		if name == "script" {
			close = scriptClose(lower, i)
		}
		if close < 0 {
			return len(body)
		}
		if name == "template" {
			if open := strings.Index(lower[i:], "<template"); open >= 0 &&
				i+open < close {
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

// styleTypeIsCSS reports whether a style element's type
// attribute lets it apply: absent, empty, or a CSS MIME
// type essence. A text/plain (or other) style element
// is never applied as a stylesheet.
func styleTypeIsCSS(tag string) bool {
	value, ok := attrValue(tag, "type")
	if !ok {
		return true
	}
	essence := strings.ToLower(strings.TrimSpace(value))
	if i := strings.Index(essence, ";"); i >= 0 {
		essence = strings.TrimSpace(essence[:i])
	}
	return essence == "" || essence == "text/css"
}

// parsePageURL parses a recorded page or font URL.
// Browsers percent-decode the host before resolving it;
// Go's parser rejects escapes there, so a host that
// only parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePageURL(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		// Protocol-relative reference: //host/path.
		if !strings.HasPrefix(raw, "//") {
			return page, err
		}
		i = -1
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// hostKey normalises a hostname for origin comparison:
// fullwidth and ideographic-dot spellings fold, case
// and a trailing dot fold, and punycode decodes, so
// the unicode and xn-- spellings of one host compare
// equal while a homoglyph host stays distinct.
func hostKey(host string) string {
	host = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3002 || r == 0xff61 {
			return '.'
		}
		return r
	}, host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return review28cDecodePunycodeHosts(host)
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
