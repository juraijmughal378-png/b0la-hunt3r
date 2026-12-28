package usbguard

import "strings"

// Review 2026-12-28: the origin key must canonicalise the
// same URL parsePage accepted for scanning. Parsing the
// raw string again with net/url failed on percent-encoded
// hosts and tab-in-scheme spellings, collapsing their key
// to "" and pooling distinct origins into one entry; a
// default port also split one origin in two. The key is
// grouping-only and never rendered.
func reviewCanonicalOriginKey(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Host == "" {
		// Unparseable spellings never pool with anything
		// but themselves.
		return "\x00raw\x00" + raw
	}
	scheme := strings.ToLower(u.Scheme)
	host := reviewHost(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") {
		port = ""
	}
	return scheme + "|" + host + "|" + port
}
