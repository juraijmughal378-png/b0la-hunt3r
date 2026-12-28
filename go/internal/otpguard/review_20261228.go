package otpguard

import (
	"regexp"
	"strings"
)

// structuredCodeParams reads code parameters from
// multipart form fields and XML elements (2026-12-28):
// a code submitted either way is a submission exactly
// like a form/JSON one. Only shapes are kept.
func structuredCodeParams(body string) []codeParam {
	if codes := multipartCodeParams(body); len(codes) > 0 {
		return codes
	}
	if strings.HasPrefix(strings.TrimSpace(body), "<") {
		return xmlCodeParams(body)
	}
	return nil
}

var multipartNameRe = regexp.MustCompile(
	`(?i)content-disposition\s*:[^\r\n]*?;\s*name\s*=\s*"?([^";\s]+)"?`)

func multipartCodeParams(body string) []codeParam {
	if !strings.Contains(strings.ToLower(body), "content-disposition") {
		return nil
	}
	out := []codeParam{}
	for _, m := range multipartNameRe.FindAllStringSubmatchIndex(body, -1) {
		name := body[m[2]:m[3]]
		normalized, ok := normalizeCodeName(name)
		if !ok {
			continue
		}
		// A file upload field is not a typed code.
		headerEnd := strings.Index(body[m[0]:], "\n")
		if headerEnd < 0 {
			continue
		}
		header := strings.ToLower(body[m[0] : m[0]+headerEnd])
		if strings.Contains(header, "filename=") {
			continue
		}
		rest := body[m[1]:]
		blank := strings.Index(rest, "\r\n\r\n")
		sep := 4
		if blank < 0 {
			blank = strings.Index(rest, "\n\n")
			sep = 2
		}
		if blank < 0 {
			continue
		}
		value := rest[blank+sep:]
		if i := strings.IndexAny(value, "\r\n"); i >= 0 {
			value = value[:i]
		}
		if strings.TrimSpace(value) == "" {
			continue
		}
		out = append(out, shapeOf(normalized, value))
	}
	return out
}

var xmlOpenRe = regexp.MustCompile(
	`<([A-Za-z][A-Za-z0-9_.-]*)(?:\s[^>]*)?>`)

func xmlCodeParams(body string) []codeParam {
	out := []codeParam{}
	for _, m := range xmlOpenRe.FindAllStringSubmatchIndex(body, -1) {
		name := body[m[2]:m[3]]
		normalized, ok := normalizeCodeName(name)
		if !ok {
			continue
		}
		rest := body[m[1]:]
		closeTag := "</" + name + ">"
		i := strings.Index(rest, closeTag)
		if i < 0 {
			continue
		}
		value := rest[:i]
		if strings.Contains(value, "<") ||
			strings.TrimSpace(value) == "" {
			continue
		}
		out = append(out, shapeOf(normalized, value))
	}
	return out
}
