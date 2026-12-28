package styleguard

import (
	"net/url"
	"strings"
)

// Review 2026-12-28b: a recorded page URL spelled the
// way a browser reads it must be judged as that page.
// The WHATWG URL parser strips tab/LF/CR anywhere in
// the input (so "htt\tps://…" is https) and trims
// leading/trailing C0 controls and space; for a special
// scheme the authority is implied even without slashes
// ("https:app.example.test/x" and "https:/app…/x" are
// https://app.example.test/x), and backslashes read as
// slashes. Go's parser drops or misreads all of these,
// so the page was skipped entirely and its origin split
// from the plain spelling in aggregation. Only the
// recorded page URL is cleaned: a CSS reference keeps
// resolveRef's judgement exactly (an https:///… import
// stays unclassifiable, as pinned).
func review28bParsePage(raw string) (*url.URL, error) {
	return parsePage(review28bCleanPageURL(raw))
}

func review28bCleanPageURL(raw string) string {
	cleaned := strings.NewReplacer("\t", "", "\r", "", "\n", "").
		Replace(strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' }))
	if i := strings.Index(cleaned, ":"); i > 0 {
		scheme := asciiLower(cleaned[:i])
		if scheme == "http" || scheme == "https" {
			rest := cleaned[i+1:]
			head, tail := rest, ""
			if j := strings.IndexAny(rest, "?#"); j >= 0 {
				head, tail = rest[:j], rest[j:]
			}
			head = strings.ReplaceAll(head, "\\", "/")
			cleaned = scheme + "://" + strings.TrimLeft(head, "/") + tail
		}
	}
	return cleaned
}
