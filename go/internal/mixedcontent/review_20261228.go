package mixedcontent

import (
	"net/url"
	"strconv"
	"strings"
)

// Wave-O review (2026-12-28): CSS loads and the document
// base URL. A <style> @import is an active (stylesheet)
// load and any CSS url() is a passive load, in a style
// element or a style attribute; CSS comments and quoted
// strings are inert. A <base href> re-targets every
// relative subresource, so an http base downgrades them
// exactly like an absolute http URL.

type cssCandidate struct {
	raw    string
	active bool
}

func cssCandidates(css string, allowImport bool) []cssCandidate {
	var out []cssCandidate
	i := 0
	for i < len(css) {
		switch {
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += 2 + end + 2
		case css[i] == '"' || css[i] == '\'':
			i = skipCSSString(css, i)
		case allowImport && css[i] == '@' &&
			hasFoldPrefix(css[i:], "@import") &&
			(i+7 >= len(css) || !isCSSIdent(css[i+7])):
			j := skipCSSSpaceAndComments(css, i+7)
			if raw, next, ok := cssURLOrString(css, j); ok {
				out = append(out, cssCandidate{raw, true})
				i = next
			} else {
				i += 7
			}
		case (i == 0 || !isCSSIdent(css[i-1])) &&
			(hasFoldPrefix(css[i:], "image-set") ||
				hasFoldPrefix(css[i:], "-webkit-image-set")):
			if cands, next, ok := imageSetCandidatesC(css, i); ok {
				out = append(out, cands...)
				i = next
			} else {
				i++
			}
		case (css[i] == 'u' || css[i] == 'U') &&
			hasFoldPrefix(css[i:], "url") &&
			(i == 0 || !isCSSIdent(css[i-1])):
			j := skipCSSSpaceAndComments(css, i+3)
			if j < len(css) && css[j] == '(' {
				if raw, next, ok := cssURLBody(css, j); ok {
					out = append(out, cssCandidate{raw, false})
					i = next
					continue
				}
			}
			i += 3
		case allowImport && css[i] == '@' &&
			func() bool { _, _, ok := cssEscapedImportAt(css, i); return ok }():
			// Escaped-identifier @import (@\69mport),
			// review 2026-12-29.
			raw, next, _ := cssEscapedImportAt(css, i)
			if raw != "" {
				out = append(out, cssCandidate{raw, true})
			}
			i = next
		case (i == 0 || !isCSSIdent(css[i-1])) &&
			(css[i] == '\\' || css[i] == 'u' || css[i] == 'U') &&
			func() bool { _, _, ok := cssEscapedURLAt(css, i); return ok }():
			// Escaped-identifier url() (u\72l(...)),
			// review 2026-12-29.
			raw, next, _ := cssEscapedURLAt(css, i)
			if raw != "" {
				out = append(out, cssCandidate{raw, false})
			}
			i = next
		default:
			i++
		}
	}
	return out
}

func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) &&
		strings.EqualFold(s[:len(prefix)], prefix)
}

func isCSSIdent(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '_' || c >= 0x80
}

func skipCSSString(css string, i int) int {
	quote := css[i]
	i++
	for i < len(css) {
		if css[i] == '\\' {
			i += 2
			continue
		}
		if css[i] == quote {
			return i + 1
		}
		i++
	}
	return len(css)
}

func skipCSSSpaceAndComments(css string, i int) int {
	for i < len(css) {
		if css[i] == ' ' || css[i] == '\t' || css[i] == '\n' ||
			css[i] == '\f' || css[i] == '\r' {
			i++
			continue
		}
		if strings.HasPrefix(css[i:], "/*") {
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return len(css)
			}
			i += 2 + end + 2
			continue
		}
		break
	}
	return i
}

// cssURLOrString parses an @import target: url(...) or a
// quoted string.
func cssURLOrString(css string, i int) (string, int, bool) {
	if i < len(css) && (css[i] == '"' || css[i] == '\'') {
		end := skipCSSString(css, i)
		if end-i < 2 {
			return "", i, false
		}
		return unescapeCSS(css[i+1 : end-1]), end, true
	}
	if hasFoldPrefix(css[i:], "url") {
		j := skipCSSSpaceAndComments(css, i+3)
		if j < len(css) && css[j] == '(' {
			return cssURLBody(css, j)
		}
	}
	return "", i, false
}

// cssURLBody parses the inside of url( starting at '('.
func cssURLBody(css string, i int) (string, int, bool) {
	j := skipCSSSpaceAndComments(css, i+1)
	if j < len(css) && (css[j] == '"' || css[j] == '\'') {
		end := skipCSSString(css, j)
		if end-j < 2 {
			return "", i, false
		}
		raw := unescapeCSS(css[j+1 : end-1])
		k := skipCSSSpaceAndComments(css, end)
		if k < len(css) && css[k] == ')' {
			k++
		}
		return raw, k, true
	}
	start := j
	for j < len(css) && css[j] != ')' {
		j++
	}
	raw := unescapeCSS(strings.TrimSpace(css[start:j]))
	if j < len(css) {
		j++
	}
	return raw, j, raw != ""
}

// unescapeCSS decodes CSS escapes (\68, \:) the way a
// browser does before resolving the URL.
func unescapeCSS(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if isHex(s[i]) {
			start := i
			for i < len(s) && i-start < 6 && isHex(s[i]) {
				i++
			}
			if n, err := strconv.ParseInt(s[start:i], 16, 32); err == nil &&
				n > 0 && n <= 0x10ffff {
				b.WriteRune(rune(n))
			}
			if i < len(s) && (s[i] == ' ' || s[i] == '\t' ||
				s[i] == '\n' || s[i] == '\r' || s[i] == '\f') {
				// one whitespace terminator is consumed
			} else {
				i--
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

// documentBase returns the effective base URL: the first
// <base href> in the document resolved against the page,
// or the page itself. Only http/https bases count.
func documentBase(tags []htmlTag, page *url.URL) *url.URL {
	for _, tag := range tags {
		if tag.name != "base" {
			continue
		}
		href, ok := tag.attrs["href"]
		if !ok || strings.TrimSpace(href) == "" {
			continue
		}
		base, err := resolveRef(page, href)
		if err == nil && base.Host != "" &&
			(strings.EqualFold(base.Scheme, "http") ||
				strings.EqualFold(base.Scheme, "https")) {
			return base
		}
		return page
	}
	return page
}
