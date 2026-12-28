package dirlisting

import (
	"net/url"
	"strings"
)

// Wave-AK second pass (2026-12-28): hidden-element
// false positives and self-link counting honesty.

var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true,
	"embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "source": true,
	"track": true, "wbr": true,
}

// elementHidden reports whether an element hides itself
// (hidden attribute, aria-hidden, display:none or
// visibility:hidden): a hidden heading or parent link
// is not a served listing a visitor can enumerate.
func elementHidden(attrs map[string]string) bool {
	if _, ok := attrs["hidden"]; ok {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(attrs["aria-hidden"]), "true") {
		return true
	}
	style := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, strings.ToLower(attrs["style"]))
	return strings.Contains(style, "display:none") ||
		strings.Contains(style, "visibility:hidden")
}

// isSelfHref reports whether a listed-file href key
// names the requested directory itself (absolute or
// absolute-URL spelling, with or without trailing
// slash): a self or sort link is navigation, not a
// listed file.
func isSelfHref(key, selfPath string) bool {
	path := key
	if strings.Contains(path, "://") {
		parsed, err := url.Parse(path)
		if err != nil {
			return false
		}
		path = parsed.Path
	}
	path = strings.TrimSuffix(path, "/")
	selfPath = strings.TrimSuffix(selfPath, "/")
	return path != "" && path == selfPath
}
