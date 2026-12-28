package speechguard

import "strings"

// Review 2026-12-28b: a recorded page URL spelled the
// way a browser reads it must be judged as that page.
// For a special scheme the authority is implied even
// without slashes ("https:app.example.test/x" and
// "https:/app.example.test/x" are
// https://app.example.test/x), and backslashes before
// the query/fragment read as slashes. Go's parser
// leaves the host empty (or rejects the backslash
// host) for all of these, so the page was skipped
// entirely. parsePage normalises through here first;
// tab/CR/LF stripping and C0 trimming already happen
// there, and percent-host decoding still runs after.
func review28bSpecialScheme(raw string) string {
	i := strings.Index(raw, ":")
	if i <= 0 {
		return raw
	}
	scheme := strings.ToLower(raw[:i])
	if scheme != "http" && scheme != "https" {
		return raw
	}
	rest := raw[i+1:]
	suffix := ""
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest, suffix = rest[:end], rest[end:]
	}
	rest = strings.ReplaceAll(rest, `\`, "/")
	return scheme + "://" + strings.TrimLeft(rest, "/") + suffix
}
