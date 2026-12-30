package errorleak

import "regexp"

// Lane AV wave7 (2026-12-30): connection-string internal
// hosts in the spellings the first DSN/ADO patterns missed
// (ADO.NET tcp: prefix, Npgsql Host=, bracketed private
// IPv6 in a DSN, amqps/ldap schemes, MySQL connect and
// access-denied lines naming a private address, resolver
// failures naming an internal suffix) and bare MSSQL/MySQL/
// Postgres error shapes. Category names only are recorded;
// DSN passwords and body values never echo.

// privateHostAlt is a private/loopback IPv4 address,
// localhost, or an internal-suffix hostname.
const privateHostAlt = `(10\.` + octet + `\.` + octet + `\.` + octet +
	`|172\.(1[6-9]|2\d|3[01])\.` + octet + `\.` + octet +
	`|192\.168\.` + octet + `\.` + octet +
	`|127\.` + octet + `\.` + octet + `\.` + octet +
	`|localhost|[\w-]+(\.[\w-]+)*\.(internal|local|corp|lan|intranet|home\.arpa))`

var extraCategoryPatternsC = map[string][]*regexp.Regexp{
	CategorySQLError: {
		regexp.MustCompile(`(?i)invalid column name '[^']+'`),
		regexp.MustCompile("(?i)unknown column `[^`]+` in 'field list'"),
		regexp.MustCompile(`(?i)duplicate entry '[^']*' for key`),
		regexp.MustCompile(`(?i)foreign key constraint fails`),
		regexp.MustCompile(`(?i)database "[^"]+" does not exist`),
		regexp.MustCompile(`(?i)unknown database '[^']+'`),
	},
	CategoryInternalHost: {
		// DSN schemes beyond the first list, and a
		// bracketed private/loopback IPv6 host in any
		// DSN (no port required).
		regexp.MustCompile(`(?i)\b(amqps|ldaps?|nats|kafka)://(?:[^\s/@]+@)?` +
			privateHostAlt + `(?::` + validPort + `)?\b`),
		regexp.MustCompile(`(?i)\b(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|rediss|amqps?|mssql|sqlserver|ldaps?)://(?:[^\s/@]+@)?\[::1\]`),
		regexp.MustCompile(`(?i)\b(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|rediss|amqps?|mssql|sqlserver|ldaps?)://(?:[^\s/@]+@)?\[(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*\]`),
		// ADO.NET with the tcp: transport prefix and
		// comma port; Npgsql-style Host= pairs.
		regexp.MustCompile(`(?i)\b(server|data source)\s*=\s*tcp:` +
			privateHostAlt + `\b`),
		regexp.MustCompile(`(?i)\bhost(name)?\s*=\s*` + privateHostAlt + `\b`),
		// MySQL client lines naming the private address
		// it tried or was denied from.
		regexp.MustCompile(`(?i)(can'?t|cannot) connect to mysql server on '?` +
			privateHostAlt + `'?`),
		regexp.MustCompile(`(?i)access denied for user '[^']*'@'` +
			privateHostAlt + `'`),
		// Resolver failures naming an internal suffix.
		regexp.MustCompile(`(?i)could not translate host name "?[\w-]+(\.[\w-]+)*\.(internal|local|corp|lan|intranet|home\.arpa)"?`),
		regexp.MustCompile(`(?i)getaddrinfo (EAI_AGAIN|EAI_NONAME) [\w-]+(\.[\w-]+)*\.(internal|local|corp|lan|intranet|home\.arpa)\b`),
	},
}

func init() {
	for i := range categoryPatterns {
		categoryPatterns[i].patterns = append(
			categoryPatterns[i].patterns,
			extraCategoryPatternsC[categoryPatterns[i].category]...)
	}
}
