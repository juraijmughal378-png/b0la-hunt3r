package targetblank

import (
	"strconv"
	"strings"
)

// Review 2026-12-28: aggregation scopes to one origin, as in
// the sibling guards. Spellings of one origin (explicit
// default port, punycode/unicode/fullwidth host, percent-
// spelled host, IPv4 spellings) share a key; the key is
// never rendered.
func reviewOriginKey(raw string) string {
	page, err := parsePage(raw)
	if err != nil || page.Host == "" {
		return ""
	}
	return strings.ToLower(page.Scheme) + "|" +
		canonicalHostname(page.Hostname()) + "|" +
		effectivePort(page)
}

// reviewEntryTieKey breaks sort ties between same-shape
// entries from different origins deterministically, so
// output order never depends on map iteration.
func reviewEntryTieKey(e Entry) string {
	statuses := make([]string, len(e.Statuses))
	for i, s := range e.Statuses {
		statuses[i] = strconv.Itoa(s)
	}
	return strings.Join(e.Identities, "\x00") + "\x01" +
		strings.Join(e.Shapes, "\x00") + "\x01" +
		strings.Join(statuses, "\x00") + "\x01" +
		strconv.Itoa(e.Hits)
}
