package errorleak

import "regexp"

// Wave-AK second pass (2026-12-28): bare SQLite/MSSQL/
// Postgres-JDBC error shapes, DNS/connect internal-host
// shapes, and server paths outside the first-pass roots
// (any Windows drive with a code/config extension,
// /usr/share, /Users). Category names only are recorded.
// Lane L (2026-12-29): DNS-resolution internal-host
// shapes with no refused verb and no host:port pair
// (Java UnknownHostException, Go dial lookup, psql
// connection-to-server) join the internal-host list.

var extraCategoryPatternsB = map[string][]*regexp.Regexp{
	CategorySQLError: {
		regexp.MustCompile(`(?i)\bno such (table|column):`),
		regexp.MustCompile(`(?i)invalid object name '`),
		regexp.MustCompile(`(?i)\b\w*sqlexception\b`),
	},
	CategoryFilePath: {
		regexp.MustCompile(`(?i)\b[a-z]:\\[\w .\\-]+\.(config|php|py|rb|js|ts|java|cs|json|ya?ml|env|ini|conf)\b`),
		regexp.MustCompile(`(?i)/(usr/share|users|var/lib|data|workspace)/[\w./-]+\.(php|py|rb|js|ts|java|json|ya?ml|env|ini|conf)\b`),
	},
	CategoryInternalHost: {
		regexp.MustCompile(`(?i)getaddrinfo ENOTFOUND [\w-]+(\.[\w-]+)*\.(internal|local|corp|lan|intranet)\b`),
		regexp.MustCompile(`(?i)connect (ETIMEDOUT|EHOSTUNREACH|ENETUNREACH) (10\.` + octet + `\.` + octet + `\.` + octet + `|172\.(1[6-9]|2\d|3[01])\.` + octet + `\.` + octet + `|192\.168\.` + octet + `\.` + octet + `|127\.` + octet + `\.` + octet + `\.` + octet + `|localhost)(?::` + validPort + `)?\b`),
		regexp.MustCompile(`(?i)\bunknownhostexception:?\s+[\w-]+(?:\.[\w-]+)*\.(internal|local|corp|lan|intranet|home\.arpa)\b`),
		regexp.MustCompile(`(?i)\bdial tcp: lookup [\w-]+(?:\.[\w-]+)*\.(internal|local|corp|lan|intranet|home\.arpa)\b`),
		regexp.MustCompile(`(?i)connection to server at "?(10\.` + octet + `\.` + octet + `\.` + octet + `|172\.(1[6-9]|2\d|3[01])\.` + octet + `\.` + octet + `|192\.168\.` + octet + `\.` + octet + `|127\.` + octet + `\.` + octet + `\.` + octet + `|localhost|[\w-]+\.(internal|local|corp|lan|intranet))\b`),
	},
}

func init() {
	for i := range categoryPatterns {
		categoryPatterns[i].patterns = append(
			categoryPatterns[i].patterns,
			extraCategoryPatternsB[categoryPatterns[i].category]...)
	}
}
