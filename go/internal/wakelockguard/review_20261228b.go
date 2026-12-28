package wakelockguard

import "strings"

// Review 2026-12-28b: a recorded page URL spelled the way
// a browser reads it must be judged as that page, parity
// with serviceworker's browser-spelled page rule. The
// WHATWG URL parser strips tab/LF/CR anywhere in the
// input (so "htt\tp://…" is http) and trims leading and
// trailing C0 controls and space; for a special scheme
// the authority is implied even without slashes
// ("http:app.example.test/x" and "http:/app…/x" are
// http://app.example.test/x), and backslashes read as
// slashes. Go's parser drops or misreads all of these, so
// the page was skipped entirely and the loud verdict lost.
func review28bCleanPageURL(raw string) string {
	cleaned := strings.NewReplacer("\t", "", "\r", "", "\n", "").
		Replace(strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' }))
	if i := strings.Index(cleaned, ":"); i > 0 {
		scheme := strings.ToLower(cleaned[:i])
		if scheme == "http" || scheme == "https" {
			rest := strings.ReplaceAll(cleaned[i+1:], "\\", "/")
			cleaned = scheme + "://" + strings.TrimLeft(rest, "/")
		}
	}
	return cleaned
}
