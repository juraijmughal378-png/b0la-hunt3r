package protopollution

import (
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// multipartFieldNameRe reads a multipart part's field
// name from its Content-Disposition header only; the
// same word in a part value is not a field name.
var multipartFieldNameRe = regexp.MustCompile(
	`(?is)content-disposition:[^\r\n]*\bname="([^"]*)"[^\r\n]*\r?\n\r?\n(.*?)(?:\r?\n--|\z)`)

func scanMultipartFieldNames(body string, found map[string]bool) {
	for _, m := range multipartFieldNameRe.FindAllStringSubmatch(body, -1) {
		scanSegments(pathSegments(m[1]), "", found)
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
	}
}
