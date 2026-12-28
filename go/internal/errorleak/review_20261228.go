package errorleak

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

// Wave-J review (2026-12-28): connection-string internal
// hosts, JS/base64/hex/form-encoded signatures, newer
// framework/SQL/path shapes and PII-shaped template
// segments. Category names only are ever recorded; DSN
// passwords and body values never echo.

var extraCategoryPatterns = map[string][]*regexp.Regexp{
	CategoryStackTrace: {
		// Rust panic without the thread prefix.
		regexp.MustCompile(`(?i)\bpanicked at [\w./\\-]+\.rs:\d+:\d+`),
	},
	CategorySQLError: {
		regexp.MustCompile(`(?i)unclosed quotation mark after the character string`),
		regexp.MustCompile(`(?i)\bsyntax error at or near "`),
		regexp.MustCompile(`(?i)\b(activerecord::statementinvalid|pg::undefined\w+)\b`),
	},
	CategoryFilePath: {
		regexp.MustCompile(`(?i)(/root|/home/[\w.-]+|~)/\.(ssh/id_[\w]+|aws/credentials|gnupg/[\w.-]+)\b`),
		regexp.MustCompile(`(?i)/etc/(passwd|shadow)\b`),
	},
	CategoryInternalHost: {
		// A DSN naming a private host discloses the
		// internal topology (and often credentials)
		// with no connection-error verb needed.
		regexp.MustCompile(`(?i)\b(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|rediss|amqp|mssql|sqlserver)://(?:[^\s/@]+@)?(10\.` + octet + `\.` + octet + `\.` + octet + `|172\.(1[6-9]|2\d|3[01])\.` + octet + `\.` + octet + `|192\.168\.` + octet + `\.` + octet + `|127\.` + octet + `\.` + octet + `\.` + octet + `|localhost|[\w-]+\.(internal|local|corp|lan|intranet))(?::` + validPort + `)?\b`),
		// ADO.NET connection strings.
		regexp.MustCompile(`(?i)\b(server|data source)\s*=\s*(10\.` + octet + `\.` + octet + `\.` + octet + `|172\.(1[6-9]|2\d|3[01])\.` + octet + `\.` + octet + `|192\.168\.` + octet + `\.` + octet + `|localhost|[\w-]+\.(internal|local|corp|lan|intranet))\b`),
	},
	CategoryVersionBanner: {
		regexp.MustCompile(`(?i)\b(lighttpd|openresty|envoy)[/ ]\d+\.\d+`),
		regexp.MustCompile(`(?i)\bx-aspnet-version:\s*\d+\.\d+`),
	},
}

func init() {
	for i := range categoryPatterns {
		categoryPatterns[i].patterns = append(
			categoryPatterns[i].patterns,
			extraCategoryPatterns[categoryPatterns[i].category]...)
	}
}

var (
	jsHexEscapeRe    = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	jsUnicodeBraceRe = regexp.MustCompile(`\\u\{([0-9a-fA-F]{1,6})\}`)
	base64TokenRe    = regexp.MustCompile(`[A-Za-z0-9+/=_-]{20,}`)
	hexTokenRe       = regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`)
	spacedHexRe      = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}[: -]){19,}[0-9a-fA-F]{2}\b`)
)

// decodedEncodedForms returns extra scan forms for
// encodings a reader trivially reverses: JS \xHH and
// \u{...} string escapes, form '+' spaces, and
// base64/hex blobs whose decoded text is printable.
// Only the decoded text is scanned for category names;
// nothing decoded is recorded.
func decodedEncodedForms(body string) string {
	// Encoded-form scanning is bounded tighter than the
	// plain scan: decoding passes over a megabyte of
	// hostile filler buy nothing.
	if len(body) > 1<<18 {
		body = body[:1<<18]
	}
	forms := []string{}
	if strings.Contains(body, `\x`) {
		forms = append(forms, jsHexEscapeRe.ReplaceAllStringFunc(body,
			func(m string) string {
				n, err := strconv.ParseUint(m[2:], 16, 8)
				if err != nil {
					return m
				}
				return string(rune(n))
			}))
	}
	if strings.Contains(body, `\u{`) {
		forms = append(forms, jsUnicodeBraceRe.ReplaceAllStringFunc(body,
			func(m string) string {
				n, err := strconv.ParseInt(m[3:len(m)-1], 16, 32)
				if err != nil || n <= 0 || n > 0x10ffff ||
					(n >= 0xd800 && n <= 0xdfff) {
					return m
				}
				return string(rune(n))
			}))
	}
	if strings.Contains(body, "+") {
		forms = append(forms, strings.ReplaceAll(body, "+", " "))
	}
	// Base64 blobs, including a second encoding level
	// (base64 of base64) and blobs glued to a word by
	// '-', '_' or '=' ("error-<blob>", "data=<blob>"),
	// which the maximal token match would otherwise
	// poison (2026-12-28 wave-AK). Total decodes stay
	// bounded.
	decoded := 0
	level := []string{body}
	for depth := 0; depth < 2 && decoded < 32; depth++ {
		next := []string{}
		for _, text := range level {
			for _, token := range base64TokenRe.FindAllString(text, 64) {
				if decoded >= 32 || len(token) > 8192 {
					break
				}
				for _, candidate := range base64Candidates(token) {
					if plain, ok := decodeBase64Token(candidate); ok {
						forms = append(forms, plain)
						next = append(next, plain)
						decoded++
						break
					}
				}
			}
		}
		level = next
	}
	// Hex dumps with pair separators ("54 72 61 …",
	// "54:72:61:…") decode just as trivially.
	for _, blob := range spacedHexRe.FindAllString(body, 8) {
		compact := strings.Map(func(r rune) rune {
			if r == ' ' || r == ':' || r == '-' {
				return -1
			}
			return r
		}, blob)
		if raw, err := hex.DecodeString(compact); err == nil &&
			printableText(raw) {
			forms = append(forms, string(raw))
		}
	}
	for _, token := range hexTokenRe.FindAllString(body, 32) {
		if len(token)%2 != 0 || len(token) > 16384 {
			continue
		}
		if raw, err := hex.DecodeString(token); err == nil &&
			printableText(raw) {
			forms = append(forms, string(raw))
		}
	}
	return strings.Join(forms, "\n")
}

// base64Candidates returns the token plus the suffixes
// after a glue separator: the last '-'/'_' (a word glued
// to a standard-alphabet blob) and the first '=' (a
// key=<blob> pair). Extra candidates only ever add a
// scan form; a signature must still match.
func base64Candidates(token string) []string {
	candidates := []string{token}
	if i := strings.LastIndexAny(token, "-_"); i > 0 &&
		len(token)-i-1 >= 20 {
		candidates = append(candidates, token[i+1:])
	}
	if i := strings.Index(token, "="); i > 0 &&
		len(token)-i-1 >= 20 {
		candidates = append(candidates, token[i+1:])
	}
	return candidates
}

func decodeBase64Token(token string) (string, bool) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(token); err == nil &&
			printableText(raw) {
			return string(raw), true
		}
	}
	return "", false
}

func printableText(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	printable := 0
	for _, c := range raw {
		if c == '\t' || c == '\n' || c == '\r' ||
			(c >= 0x20 && c <= 0x7e) {
			printable++
		}
	}
	return printable*10 >= len(raw)*9
}

// piiSegment reports a phone/card/national-ID-shaped
// segment (digits joined by separators, at least seven
// digits): it is a person's identifier, not route
// structure, and must never print in a template.
func piiSegment(seg string) bool {
	digits, separators := 0, 0
	for i, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '-' || r == '.' || r == '(' || r == ')' ||
			r == ' ' || r == '_':
			separators++
		case r == '+' && i == 0:
			separators++
		default:
			return false
		}
	}
	return digits >= 7 && separators > 0
}
