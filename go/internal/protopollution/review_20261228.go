package protopollution

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// multipartFieldNameRe reads a multipart part's field
// name from its Content-Disposition header only; the
// same word in a part value is not a field name. Further
// part headers (Content-Type above all) may sit between
// the disposition line and the blank line (2026-12-29);
// the lazy header-line run stops at the first blank line
// so value lines are never read as headers.
var multipartFieldNameRe = regexp.MustCompile(
	`(?is)content-disposition:([^\r\n]*)(?:\r?\n[^\r\n]+)*?\r?\n\r?\n(.*?)(?:\r?\n--|\z)`)

// multipartNameParamRe reads every name parameter spelling
// on the disposition line (2026-12-29c): double-quoted,
// single-quoted, unquoted and RFC 5987 name*=charset”value.
// filename= never matches: \bname has no boundary inside it.
var multipartNameParamRe = regexp.MustCompile(
	`(?i)\bname(\*)?\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s]+))`)

func scanMultipartFieldNames(body string, found map[string]bool) {
	for _, m := range multipartFieldNameRe.FindAllStringSubmatch(body, -1) {
		for _, pm := range multipartNameParamRe.FindAllStringSubmatch(m[1], -1) {
			name := pm[2] + pm[3] + pm[4]
			if pm[1] == "*" {
				// RFC 5987: charset'lang'percent-encoded.
				if parts := strings.SplitN(name, "'", 3); len(parts) == 3 {
					name = parts[2]
				}
				if decoded, err := url.PathUnescape(name); err == nil {
					name = decoded
				}
			}
			scanSegments(pathSegments(name), "", found)
		}
		// A JSON document in the part value reaches the
		// same merge as a form-field value (review
		// 2026-12-28b); plain words stay inert because
		// scanJSONValue requires a JSON document.
		scanJSONValue(m[2], found)
	}
}

// scanJSONValue walks a form field value that is itself
// a JSON document, by object keys only.
func scanJSONValue(value string, found map[string]bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return
	}
	if parsed, err := jsonx.Parse([]byte(trimmed)); err == nil {
		scanJSON(parsed, "", 0, found)
		scanJSONRawKeys(trimmed, found)
	}
}
