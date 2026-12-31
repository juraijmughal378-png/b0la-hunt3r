package downloadguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strconv"
	"strings"
)

// Second pass 2026-12-29: an anchor built in script —
// const a = document.createElement('a'); a.href = ...;
// a.download = ...; a.click() — is the same download
// shape as a markup <a download> link, and evaded the
// tag scan entirely. String literals are placeholdered
// first (the lexJS shape the other guards use) so code
// quoted inside a string or comment stays inert; the
// alias must be created as an anchor, given both href
// and download (property or setAttribute spelling), and
// clicked, in that order.

var (
	h29bCreateAnchorRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)?createElement\s*\(\s*(\x01[0-9]+\x02)\s*\)`)
	h29bPlaceholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

// scriptAnchorHrefs returns the href values of script-
// built download anchors that are clicked.
func scriptAnchorHrefs(content string) []string {
	code, literals := h29bLex(content)
	type creation struct {
		alias string
		end   int
	}
	var creations []creation
	for _, m := range h29bCreateAnchorRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
			continue
		}
		// createElement tag names are ASCII
		// case-insensitive in an HTML document
		// (2026-12-29c).
		if !strings.EqualFold(h29bLiteral(literals, code[m[4]:m[5]]), "a") {
			continue
		}
		creations = append(creations, creation{code[m[2]:m[3]], m[1]})
	}
	for _, m := range h29cCreateAnchorNSRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
			continue
		}
		// Only the XHTML namespace makes an anchor;
		// an SVG <a> is a different element.
		if h29bLiteral(literals, code[m[4]:m[5]]) !=
			"http://www.w3.org/1999/xhtml" ||
			!strings.EqualFold(h29bLiteral(literals, code[m[6]:m[7]]), "a") {
			continue
		}
		creations = append(creations, creation{code[m[2]:m[3]], m[1]})
	}
	var hrefs []string
	for _, c := range creations {
		rest := code[c.end:]
		href, hrefAt, downloadAt := "", -1, -1
		aliases := h29cAnchorAliases(rest, c.alias)
		for _, alias := range aliases {
			quoted := regexp.QuoteMeta(alias)
			if v, at := h29bAssignedValue(rest, literals, quoted, "href"); at >= 0 &&
				(hrefAt < 0 || at < hrefAt) {
				href, hrefAt = v, at
			}
			if _, at := h29bAssignedValue(rest, literals, quoted, "download"); at >= 0 &&
				(downloadAt < 0 || at < downloadAt) {
				downloadAt = at
			}
		}
		clickAt := h29cClickOffset(rest, aliases)
		if href == "" || hrefAt < 0 || downloadAt < 0 || clickAt < 0 {
			continue
		}
		if clickAt < hrefAt || clickAt < downloadAt {
			continue
		}
		hrefs = append(hrefs, href)
	}
	return hrefs
}

// h29bAssignedValue finds alias.prop = 'value' or
// alias.setAttribute('prop', 'value') in code, returning
// the literal value and its offset (-1 when absent; a
// download assignment with an empty value still counts
// as present, matching the bare download attribute).
func h29bAssignedValue(code string, literals []string, alias, prop string) (string, int) {
	propRe := regexcache.MustCompile(`\b` + alias + `\s*\.\s*` + prop +
		`\s*=\s*(\x01[0-9]+\x02)`)
	if m := propRe.FindStringSubmatchIndex(code); m != nil {
		return h29bLiteral(literals, code[m[2]:m[3]]), m[0]
	}
	attrRe := regexcache.MustCompile(`\b` + alias +
		`\s*\.\s*setAttribute\s*\(\s*(\x01[0-9]+\x02)\s*,\s*(\x01[0-9]+\x02)\s*\)`)
	for _, m := range attrRe.FindAllStringSubmatchIndex(code, -1) {
		if h29bLiteral(literals, code[m[2]:m[3]]) == prop {
			return h29bLiteral(literals, code[m[4]:m[5]]), m[0]
		}
	}
	if v, at := h29cAssignedValueExtra(code, literals, alias, prop); at >= 0 {
		return v, at
	}
	// A bare property assignment with a non-literal value
	// still sets the attribute (download = name); only
	// presence matters for download, and href needs the
	// literal to judge, so report presence with "".
	bareRe := regexcache.MustCompile(`\b` + alias + `\s*\.\s*` + prop + `\s*=`)
	if m := bareRe.FindStringIndex(code); m != nil && prop == "download" {
		return "", m[0]
	}
	return "", -1
}

func h29bLiteral(literals []string, placeholder string) string {
	m := h29bPlaceholderRe.FindStringSubmatch(placeholder)
	if m == nil {
		return ""
	}
	n, err := strconv.Atoi(m[1])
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

// h29bLex placeholders string/template literals as
// \x01<index>\x02 (decoded values returned) and drops
// comments, so quoted code cannot match the patterns.
func h29bLex(src string) (string, []string) {
	var out strings.Builder
	var literals []string
	emit := func(value string) {
		out.WriteString("\x01" + strconv.Itoa(len(literals)) + "\x02")
		literals = append(literals, value)
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
		case c == '\'' || c == '"' || c == '`':
			value, next := h29bScanQuoted(src, i)
			emit(value)
			i = next
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String(), literals
}

func h29bScanQuoted(src string, i int) (string, int) {
	quote := src[i]
	i++
	var value strings.Builder
	for i < len(src) {
		c := src[i]
		if c == '\\' && i+1 < len(src) {
			// Keep the escaped character itself; href
			// values here are plain URLs.
			value.WriteByte(src[i+1])
			i += 2
			continue
		}
		if c == quote {
			return value.String(), i + 1
		}
		if quote == '`' && c == '$' && i+1 < len(src) && src[i+1] == '{' {
			// Interpolated template: not a plain literal.
			return "\x00", i + 2
		}
		if quote != '`' && c == '\n' {
			return value.String(), i
		}
		value.WriteByte(c)
		i++
	}
	return value.String(), i
}
