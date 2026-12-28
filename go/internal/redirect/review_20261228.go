package redirect

import "regexp"

// multipartFieldRe reads one multipart form part: the
// field name from its Content-Disposition header and the
// first line of its value. A name= quoted inside another
// field's value has no header before it and stays inert.
var multipartFieldRe = regexp.MustCompile(
	`(?i)content-disposition:[^\r\n]*\bname="([^"]*)"[^\r\n]*\r?\n\r?\n([^\r\n]*)`)

func multipartRedirectParams(body string) map[string][]string {
	out := map[string][]string{}
	for _, m := range multipartFieldRe.FindAllStringSubmatch(body, -1) {
		if isRedirectParam(m[1]) {
			out[m[1]] = append(out[m[1]], m[2])
		}
	}
	return out
}
