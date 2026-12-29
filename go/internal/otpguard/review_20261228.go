package otpguard

import (
	"html"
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
		// A prefixed field name (x:otp) names the
		// same code by its local name (2026-12-29).
		local := name
		if i := strings.LastIndex(local, ":"); i >= 0 {
			local = local[i+1:]
		}
		normalized, ok := normalizeCodeName(local)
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

var cdataSectionRe = regexp.MustCompile(`(?s)<!\[CDATA\[(.*?)\]\]>`)

var xmlOpenRe = regexp.MustCompile(
	`<([A-Za-z][A-Za-z0-9_.:-]*)(?:\s[^>]*)?>`)

var xmlAttrRe = regexp.MustCompile(
	`([A-Za-z][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)

func xmlCodeParams(body string) []codeParam {
	out := []codeParam{}
	for _, m := range xmlOpenRe.FindAllStringSubmatchIndex(body, -1) {
		// A code carried as an attribute (<req
		// otp="…"/>, namespaced or reference-spelled)
		// is the same submission as the element form
		// (2026-12-29c).
		for _, a := range xmlAttrRe.FindAllStringSubmatch(body[m[0]:m[1]], -1) {
			local := a[1]
			if i := strings.LastIndex(local, ":"); i >= 0 {
				local = local[i+1:]
			}
			normalized, ok := normalizeCodeName(local)
			if !ok {
				continue
			}
			value := a[2]
			if value == "" {
				value = a[3]
			}
			value = html.UnescapeString(value)
			if strings.TrimSpace(value) != "" {
				out = append(out, shapeOf(normalized, value))
			}
		}
		name := body[m[2]:m[3]]
		// A namespaced element (<x:otp>) names the
		// same code by its local name (2026-12-29).
		local := name
		if i := strings.LastIndex(local, ":"); i >= 0 {
			local = local[i+1:]
		}
		normalized, ok := normalizeCodeName(local)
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
		// Character references (&#55;, &#x37;) and
		// CDATA spell the same code to the XML
		// parser (2026-12-29b).
		value = cdataSectionRe.ReplaceAllString(value, "$1")
		if strings.Contains(value, "<") ||
			strings.TrimSpace(value) == "" {
			continue
		}
		value = html.UnescapeString(value)
		out = append(out, shapeOf(normalized, value))
	}
	return out
}
