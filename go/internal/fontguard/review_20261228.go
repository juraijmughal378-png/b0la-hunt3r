package fontguard

import "strings"

// Review 2026-12-28: CSS escape spellings of identifiers.
// A CSS ident may spell any character as an escape and names
// are compared after unescaping, so @\66ont-face, \73rc:,
// \75rl(...) and font-\64isplay:\73wap are exactly
// @font-face, src:, url(...) and font-display:swap to a
// browser. Matching those names literally let an http font
// on an https page evade the loud verdict by escaping one
// letter of the at-keyword or descriptor.

// isFontFaceAtKeyword reports whether css[i] (an '@')
// opens a font-face at-rule, in any escape spelling; the
// ident is consumed whole, so @font-face2 is a different
// at-rule, not a prefix match.
func isFontFaceAtKeyword(css string, i int) bool {
	name, _ := parseCSSIdent(css, i+1)
	return strings.EqualFold(name, "font-face")
}

// parseCSSIdent consumes the ident sequence starting at
// css[i] (ident characters and escapes) and returns its
// decoded form and the index just past it. An escape of a
// newline is not part of an ident, as in CSS.
func parseCSSIdent(css string, i int) (string, int) {
	var decoded strings.Builder
	for i < len(css) {
		c := css[i]
		if c == '\\' {
			if i+1 >= len(css) || css[i+1] == '\n' ||
				css[i+1] == '\r' || css[i+1] == '\f' {
				break
			}
			// One escape: up to six hex digits plus an
			// optional whitespace terminator, or a single
			// character. cssUnescape decodes the span.
			end := i + 2
			if isHex(css[i+1]) {
				end = i + 1
				for end < len(css) && end < i+7 && isHex(css[end]) {
					end++
				}
				if end < len(css) && isHTMLSpace(css[end]) {
					if css[end] == '\r' && end+1 < len(css) &&
						css[end+1] == '\n' {
						end++
					}
					end++
				}
			} else if css[i+1] >= 0x80 {
				for end < len(css) && css[end] >= 0x80 {
					end++
				}
			}
			decoded.WriteString(cssUnescape(css[i:end]))
			i = end
			continue
		}
		if !isCSSIdent(c) {
			break
		}
		decoded.WriteByte(c)
		i++
	}
	return decoded.String(), i
}

// cssKnownIdents are the descriptor, function and keyword
// names this package matches literally; an escaped spelling
// of one is rewritten to the plain name before matching.
var cssKnownIdents = map[string]bool{
	"url": true, "local": true, "format": true,
	"src": true, "font-display": true,
	"auto": true, "block": true, "swap": true,
	"fallback": true, "optional": true,
	"woff2": true, "woff": true, "truetype": true,
	"opentype": true, "embedded-opentype": true,
	"svg": true, "collection": true,
}

// decodeCSSIdents rewrites escaped spellings of known
// idents outside strings to their plain names. Strings are
// copied verbatim (an escape inside a quoted url or family
// name is data, decoded later where CSS decodes it), and
// unknown idents keep their original spelling, so an
// unquoted url argument's own escapes still reach
// cssUnescape unchanged.
func decodeCSSIdents(css string) string {
	if !strings.Contains(css, `\`) {
		return css
	}
	var out strings.Builder
	for i := 0; i < len(css); {
		c := css[i]
		if c == '"' || c == '\'' {
			end := skipCSSString(css, i)
			out.WriteString(css[i:end])
			i = end
			continue
		}
		if c == '\\' || c == '-' || c == '_' || c >= 0x80 ||
			c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			decoded, end := parseCSSIdent(css, i)
			if end > i && cssKnownIdents[strings.ToLower(decoded)] {
				out.WriteString(decoded)
			} else if end > i {
				out.WriteString(css[i:end])
			} else {
				out.WriteByte(c)
				end = i + 1
			}
			i = end
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String()
}
