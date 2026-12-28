package mixedcontent

import "strings"

// Wave-AU review (2026-12-28), third pass: the CSS
// image-set() function takes plain string URLs as well as
// url() — image-set("http://…" 1x) is a passive load the
// url()-only scan missed. imageSetCandidatesC consumes one
// image-set(...) / -webkit-image-set(...) and returns every
// string and url() candidate inside it.
func imageSetCandidatesC(css string, i int) ([]cssCandidate, int, bool) {
	nameLen := len("image-set")
	if hasFoldPrefix(css[i:], "-webkit-image-set") {
		nameLen = len("-webkit-image-set")
	}
	j := skipCSSSpaceAndComments(css, i+nameLen)
	if j >= len(css) || css[j] != '(' {
		return nil, i, false
	}
	var out []cssCandidate
	depth := 1
	for k := j + 1; k < len(css); {
		switch {
		case strings.HasPrefix(css[k:], "/*"):
			end := strings.Index(css[k+2:], "*/")
			if end < 0 {
				return nil, i, false
			}
			k += 2 + end + 2
		case css[k] == '"' || css[k] == '\'':
			end := skipCSSString(css, k)
			if end-k >= 2 {
				out = append(out, cssCandidate{
					unescapeCSS(css[k+1 : end-1]), false})
			}
			k = end
		case (css[k] == 'u' || css[k] == 'U') &&
			hasFoldPrefix(css[k:], "url") &&
			(k == 0 || !isCSSIdent(css[k-1])):
			p := skipCSSSpaceAndComments(css, k+3)
			if p < len(css) && css[p] == '(' {
				if raw, next, ok := cssURLBody(css, p); ok {
					out = append(out, cssCandidate{raw, false})
					k = next
					continue
				}
			}
			k += 3
		case css[k] == '(':
			depth++
			k++
		case css[k] == ')':
			depth--
			k++
			if depth == 0 {
				return out, k, true
			}
		default:
			k++
		}
	}
	return nil, i, false
}
