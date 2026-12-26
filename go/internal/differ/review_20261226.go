package differ

// Held-out probing (2026-12-26). False-equals found:
// account-state counters (unread/session/credits/points
// *_count), account-state *_at times (last_login_at,
// password_changed_at), entitlement valid_until, and a
// transaction record's timestamp all masked as fetch
// bookkeeping. False-differents found: asset cache-buster
// ?v= in JSON strings, generated_in_ms, viewers_now,
// abbreviated relative labels ("5m ago"), stringly-typed
// scalars ("42"/"1250.50"/"true" vs typed values), UUID and
// email-domain case, HTML entities and NFD spelling in JSON
// strings, BOM/CRLF text, XML CDATA/attribute order, set-like
// array order, deploy_id and rate_limit_remaining rotation.
//
// Canonicalisation here only merges spellings of the same
// value; it never masks a value away. Guards: epoch-shaped
// and long digit strings keep their shape mask (two
// different epoch strings still merge as <epoch>, they do
// not become distinct numbers), leading-zero strings stay
// strings ("007" is not 7), the email local part keeps its
// case, and only the five XML entities plus numeric
// character references decode.

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaskRateLimit is the placeholder for a rotating
// rate-limit-remaining measurement (numeric only, like the
// timing class: prose or a container under the label is
// content/structure, never collapsed).
const MaskRateLimit = "<rate-limit>"

// isRateLimitKey: exact remaining-quota spellings. The
// counter decrements because the fetch happened, so it
// rotates between two fetches of one object. quota_remaining
// and credits are account state and deliberately absent.
func isRateLimitKey(snake, compact string) bool {
	switch compact {
	case "ratelimitremaining", "xratelimitremaining",
		"ratelimitreset", "xratelimitreset":
		return true
	}
	return false
}

// canonicalScalarValue canonicalises one JSON string leaf:
// stringly-typed number/bool spellings become the typed
// value, a UUID lowercases, an email domain lowercases,
// XML entities decode and Latin combining marks compose
// (NFD -> NFC). ok=false leaves the string to the ordinary
// masking path. idKey keeps bool/entity canonicalisation
// off: an identifier is signal verbatim apart from the
// case/composition spellings of the same identifier.
func canonicalScalarValue(s string, idKey bool, keySnake string) (any, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == s {
		if isUUIDShape(trimmed) {
			return strings.ToLower(trimmed), true
		}
		// Typed canonicalisation only inside a field:
		// a root scalar passed to NormalizeValue keeps
		// its type.
		if !idKey && keySnake != "" {
			if trimmed == "true" {
				return true, true
			}
			if trimmed == "false" {
				return false, true
			}
		}
		// A version string is not a number: "1.20" and
		// "1.2" are different releases.
		if keySnake != "" && keySnake != "version" &&
			!strings.HasSuffix(keySnake, "_version") {
			if n, ok := canonicalNumericString(trimmed); ok {
				return n, true
			}
		}
		if !idKey {
			if email, ok := canonicalEmailDomain(trimmed); ok {
				return email, true
			}
		}
	}
	if idKey {
		if composed := composeLatinMarks(s); composed != s {
			return composed, true
		}
		return nil, false
	}
	out := s
	if strings.Contains(out, "&") {
		out = decodeXMLEntities(out)
	}
	out = composeLatinMarks(out)
	if out != s {
		return out, true
	}
	return nil, false
}

func isUUIDShape(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
				c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// canonicalNumericString accepts only the canonical decimal
// spelling an API emits for a stringly-typed number: no
// leading zeros, no sign-plus, no spaces, at most 19
// significant digits. Epoch-shaped strings are refused so
// the <epoch> shape mask keeps deciding them.
func canonicalNumericString(s string) (json.Number, bool) {
	if s == "" || len(s) > 24 {
		return "", false
	}
	if epochShaped(s) && plausibleEpoch(s) {
		return "", false
	}
	i := 0
	if s[0] == '-' {
		i++
		if len(s) == 1 {
			return "", false
		}
	}
	intStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == intStart {
		return "", false
	}
	if i-intStart > 1 && s[intStart] == '0' {
		return "", false // "007" / "0123" keep their zeros
	}
	digits := i - intStart
	if i < len(s) && s[i] == '.' {
		i++
		fracStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return "", false
		}
		digits += i - fracStart
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		expStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return "", false
		}
	}
	if i != len(s) || digits > 19 {
		return "", false
	}
	return normalizeNumber(json.Number(s)), true
}

// canonicalEmailDomain lowercases only the domain of a
// whole-value email address; the local part is
// case-sensitive signal and stays.
func canonicalEmailDomain(s string) (string, bool) {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at != strings.LastIndexByte(s, '@') ||
		strings.ContainsAny(s, " \t\r\n<>\"'") {
		return "", false
	}
	domain := s[at+1:]
	if !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") ||
		strings.HasSuffix(domain, ".") {
		return "", false
	}
	lower := strings.ToLower(domain)
	if lower == domain {
		return "", false
	}
	return s[:at+1] + lower, true
}

var xmlEntityRe = regexp.MustCompile(
	`&(?:amp|lt|gt|quot|apos|#\d{1,7}|#[xX][0-9a-fA-F]{1,6});`)

// decodeXMLEntities decodes the five XML entities and
// numeric character references in a JSON string (the
// HTML-in-JSON double-encoding APIs emit). Named HTML
// entities (&copy;) are left alone: they are as likely to
// be literal text. Decoding runs before embedded-secret
// masking, so an encoded "password&#61;…" still masks.
func decodeXMLEntities(s string) string {
	return xmlEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		switch m {
		case "&amp;":
			return "&"
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&quot;":
			return `"`
		case "&apos;":
			return "'"
		}
		body := m[2 : len(m)-1]
		var n int64
		var err error
		if body[0] == 'x' || body[0] == 'X' {
			n, err = strconv.ParseInt(body[1:], 16, 32)
		} else {
			n, err = strconv.ParseInt(body, 10, 32)
		}
		if err != nil || n <= 0 || n > 0x10FFFF ||
			n >= 0xD800 && n <= 0xDFFF {
			return m
		}
		return string(rune(n))
	})
}

// composeLatinMarks composes Latin base letters followed
// by one common combining mark into the precomposed rune
// (NFD -> NFC for the Latin repertoire names use). Other
// scripts and stacked marks pass through unchanged, so a
// homograph or a genuinely different spelling still
// differs.
func composeLatinMarks(s string) string {
	// Combining marks U+0300–U+036F encode with a 0xCC or
	// 0xCD lead byte; gate on that instead of a rune set
	// scan per string.
	if !strings.Contains(s, "\xcc") && !strings.Contains(s, "\xcd") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		rest := s[size:]
		if r < 0x80 && len(rest) > 0 {
			mark, markSize := utf8.DecodeRuneInString(rest)
			if composed, ok := latinComposition[[2]rune{r, mark}]; ok {
				out.WriteRune(composed)
				s = rest[markSize:]
				continue
			}
		}
		out.WriteRune(r)
		s = rest
	}
	return out.String()
}

var latinComposition = func() map[[2]rune]rune {
	table := []rune(latinCompositionTriples)
	out := make(map[[2]rune]rune, len(table)/3)
	for i := 0; i+2 < len(table); i += 3 {
		out[[2]rune{table[i], table[i+1]}] = table[i+2]
	}
	return out
}()

// latinCompositionTriples packs (base, combining mark,
// precomposed) rune triples for ASCII bases with the
// common Latin marks (grave, acute, circumflex, tilde,
// macron, breve, dot, diaeresis, ring, double acute,
// caron, cedilla, ogonek).
const latinCompositionTriples = "" +
	"\u0061\u0300\u00e0\u0061\u0301\u00e1\u0061\u0302\u00e2\u0061\u0303\u00e3" +
	"\u0061\u0304\u0101\u0061\u0306\u0103\u0061\u0307\u0227\u0061\u0308\u00e4" +
	"\u0061\u030a\u00e5\u0061\u030c\u01ce\u0061\u0328\u0105\u0062\u0307\u1e03" +
	"\u0063\u0301\u0107\u0063\u0302\u0109\u0063\u0307\u010b\u0063\u030c\u010d" +
	"\u0063\u0327\u00e7\u0064\u0307\u1e0b\u0064\u030c\u010f\u0064\u0327\u1e11" +
	"\u0065\u0300\u00e8\u0065\u0301\u00e9\u0065\u0302\u00ea\u0065\u0303\u1ebd" +
	"\u0065\u0304\u0113\u0065\u0306\u0115\u0065\u0307\u0117\u0065\u0308\u00eb" +
	"\u0065\u030c\u011b\u0065\u0327\u0229\u0065\u0328\u0119\u0066\u0307\u1e1f" +
	"\u0067\u0301\u01f5\u0067\u0302\u011d\u0067\u0304\u1e21\u0067\u0306\u011f" +
	"\u0067\u0307\u0121\u0067\u030c\u01e7\u0067\u0327\u0123\u0068\u0302\u0125" +
	"\u0068\u0307\u1e23\u0068\u0308\u1e27\u0068\u030c\u021f\u0068\u0327\u1e29" +
	"\u0069\u0300\u00ec\u0069\u0301\u00ed\u0069\u0302\u00ee\u0069\u0303\u0129" +
	"\u0069\u0304\u012b\u0069\u0306\u012d\u0069\u0308\u00ef\u0069\u030c\u01d0" +
	"\u0069\u0328\u012f\u006a\u0302\u0135\u006a\u030c\u01f0\u006b\u0301\u1e31" +
	"\u006b\u030c\u01e9\u006b\u0327\u0137\u006c\u0301\u013a\u006c\u030c\u013e" +
	"\u006c\u0327\u013c\u006d\u0301\u1e3f\u006d\u0307\u1e41\u006e\u0300\u01f9" +
	"\u006e\u0301\u0144\u006e\u0303\u00f1\u006e\u0307\u1e45\u006e\u030c\u0148" +
	"\u006e\u0327\u0146\u006f\u0300\u00f2\u006f\u0301\u00f3\u006f\u0302\u00f4" +
	"\u006f\u0303\u00f5\u006f\u0304\u014d\u006f\u0306\u014f\u006f\u0307\u022f" +
	"\u006f\u0308\u00f6\u006f\u030b\u0151\u006f\u030c\u01d2\u006f\u0328\u01eb" +
	"\u0070\u0301\u1e55\u0070\u0307\u1e57\u0072\u0301\u0155\u0072\u0307\u1e59" +
	"\u0072\u030c\u0159\u0072\u0327\u0157\u0073\u0301\u015b\u0073\u0302\u015d" +
	"\u0073\u0307\u1e61\u0073\u030c\u0161\u0073\u0327\u015f\u0074\u0307\u1e6b" +
	"\u0074\u0308\u1e97\u0074\u030c\u0165\u0074\u0327\u0163\u0075\u0300\u00f9" +
	"\u0075\u0301\u00fa\u0075\u0302\u00fb\u0075\u0303\u0169\u0075\u0304\u016b" +
	"\u0075\u0306\u016d\u0075\u0308\u00fc\u0075\u030a\u016f\u0075\u030b\u0171" +
	"\u0075\u030c\u01d4\u0075\u0328\u0173\u0076\u0303\u1e7d\u0077\u0300\u1e81" +
	"\u0077\u0301\u1e83\u0077\u0302\u0175\u0077\u0307\u1e87\u0077\u0308\u1e85" +
	"\u0077\u030a\u1e98\u0078\u0307\u1e8b\u0078\u0308\u1e8d\u0079\u0300\u1ef3" +
	"\u0079\u0301\u00fd\u0079\u0302\u0177\u0079\u0303\u1ef9\u0079\u0304\u0233" +
	"\u0079\u0307\u1e8f\u0079\u0308\u00ff\u0079\u030a\u1e99\u007a\u0301\u017a" +
	"\u007a\u0302\u1e91\u007a\u0307\u017c\u007a\u030c\u017e\u0041\u0300\u00c0" +
	"\u0041\u0301\u00c1\u0041\u0302\u00c2\u0041\u0303\u00c3\u0041\u0304\u0100" +
	"\u0041\u0306\u0102\u0041\u0307\u0226\u0041\u0308\u00c4\u0041\u030a\u00c5" +
	"\u0041\u030c\u01cd\u0041\u0328\u0104\u0042\u0307\u1e02\u0043\u0301\u0106" +
	"\u0043\u0302\u0108\u0043\u0307\u010a\u0043\u030c\u010c\u0043\u0327\u00c7" +
	"\u0044\u0307\u1e0a\u0044\u030c\u010e\u0044\u0327\u1e10\u0045\u0300\u00c8" +
	"\u0045\u0301\u00c9\u0045\u0302\u00ca\u0045\u0303\u1ebc\u0045\u0304\u0112" +
	"\u0045\u0306\u0114\u0045\u0307\u0116\u0045\u0308\u00cb\u0045\u030c\u011a" +
	"\u0045\u0327\u0228\u0045\u0328\u0118\u0046\u0307\u1e1e\u0047\u0301\u01f4" +
	"\u0047\u0302\u011c\u0047\u0304\u1e20\u0047\u0306\u011e\u0047\u0307\u0120" +
	"\u0047\u030c\u01e6\u0047\u0327\u0122\u0048\u0302\u0124\u0048\u0307\u1e22" +
	"\u0048\u0308\u1e26\u0048\u030c\u021e\u0048\u0327\u1e28\u0049\u0300\u00cc" +
	"\u0049\u0301\u00cd\u0049\u0302\u00ce\u0049\u0303\u0128\u0049\u0304\u012a" +
	"\u0049\u0306\u012c\u0049\u0307\u0130\u0049\u0308\u00cf\u0049\u030c\u01cf" +
	"\u0049\u0328\u012e\u004a\u0302\u0134\u004b\u0301\u1e30\u004b\u030c\u01e8" +
	"\u004b\u0327\u0136\u004c\u0301\u0139\u004c\u030c\u013d\u004c\u0327\u013b" +
	"\u004d\u0301\u1e3e\u004d\u0307\u1e40\u004e\u0300\u01f8\u004e\u0301\u0143" +
	"\u004e\u0303\u00d1\u004e\u0307\u1e44\u004e\u030c\u0147\u004e\u0327\u0145" +
	"\u004f\u0300\u00d2\u004f\u0301\u00d3\u004f\u0302\u00d4\u004f\u0303\u00d5" +
	"\u004f\u0304\u014c\u004f\u0306\u014e\u004f\u0307\u022e\u004f\u0308\u00d6" +
	"\u004f\u030b\u0150\u004f\u030c\u01d1\u004f\u0328\u01ea\u0050\u0301\u1e54" +
	"\u0050\u0307\u1e56\u0052\u0301\u0154\u0052\u0307\u1e58\u0052\u030c\u0158" +
	"\u0052\u0327\u0156\u0053\u0301\u015a\u0053\u0302\u015c\u0053\u0307\u1e60" +
	"\u0053\u030c\u0160\u0053\u0327\u015e\u0054\u0307\u1e6a\u0054\u030c\u0164" +
	"\u0054\u0327\u0162\u0055\u0300\u00d9\u0055\u0301\u00da\u0055\u0302\u00db" +
	"\u0055\u0303\u0168\u0055\u0304\u016a\u0055\u0306\u016c\u0055\u0308\u00dc" +
	"\u0055\u030a\u016e\u0055\u030b\u0170\u0055\u030c\u01d3\u0055\u0328\u0172" +
	"\u0056\u0303\u1e7c\u0057\u0300\u1e80\u0057\u0301\u1e82\u0057\u0302\u0174" +
	"\u0057\u0307\u1e86\u0057\u0308\u1e84\u0058\u0307\u1e8a\u0058\u0308\u1e8c" +
	"\u0059\u0300\u1ef2\u0059\u0301\u00dd\u0059\u0302\u0176\u0059\u0303\u1ef8" +
	"\u0059\u0304\u0232\u0059\u0307\u1e8e\u0059\u0308\u0178\u005a\u0301\u0179" +
	"\u005a\u0302\u1e90\u005a\u0307\u017b\u005a\u030c\u017d"

// relativeLabelShape: a whole-value relative-time label
// ("5m ago", "2 hours ago", "just now") at the same
// magnitude cap the text profile uses — seconds/minutes/
// hours only, so "30 days ago" recency stays content.
var relativeLabelRe = regexp.MustCompile(
	`(?i)^(?:(\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours)\s+ago|just\s+now)$`)

func relativeLabelShape(s string) bool {
	groups := relativeLabelRe.FindStringSubmatch(s)
	if groups == nil {
		return false
	}
	if groups[1] == "" {
		return true // just now
	}
	n, err := strconv.Atoi(groups[1])
	if err != nil {
		return false
	}
	switch strings.ToLower(groups[2]) {
	case "s", "sec", "secs", "second", "seconds":
		return n <= 7200
	case "m", "min", "mins", "minute", "minutes":
		return n <= 120
	default:
		return n <= 48
	}
}

// sortSetLikeArray sorts a string array under a set-like
// field name (permissions, tags, scopes, roles, …): order
// in a set is serialisation noise, while a ranked list
// keeps its order because its name is not in the list.
// Multiplicity is kept; non-string elements refuse.
func sortSetLikeArray(parentKey string, items []any) []any {
	switch snakeKey(parentKey) {
	case "permissions", "permission", "tags", "scopes",
		"roles", "features", "categories", "labels",
		"capabilities", "grants":
	default:
		return items
	}
	strs := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			return items
		}
		strs[i] = s
	}
	sort.Strings(strs)
	out := make([]any, len(items))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

// assetVersionParamRe: ?v=/&ver=/&version= on an asset URL
// inside a JSON string or text body — the same rule the
// HTML profile applies to src/href. ?v= on a page/API URL
// can name content and stays.
var assetVersionParamRe = regexp.MustCompile(
	`(?i)(\.(?:js|css|png|jpe?g|gif|svg|webp|ico|woff2?)(?:\?[^"'\s<>]*?)?[?&](?:v|ver|version)=)[^&\s"'<>#]*`)

func replaceAssetVersionParams(s string) string {
	return assetVersionParamRe.ReplaceAllStringFunc(s,
		func(match string) string {
			eq := strings.LastIndexByte(match, '=')
			if eq < 0 || !cacheBusterValueMasks(match[eq+1:]) {
				return match
			}
			return match[:eq+1] + MaskVolatile
		})
}

// canonicalizeXMLResidual unwraps CDATA sections to their
// escaped text spelling and sorts each tag's attributes by
// name, so serialisation variants of one document compare
// equal. Comments, processing instructions and text pass
// through; attribute values keep their raw spelling.
func canonicalizeXMLResidual(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for len(s) > 0 {
		lt := strings.IndexByte(s, '<')
		if lt < 0 {
			out.WriteString(s)
			break
		}
		out.WriteString(s[:lt])
		s = s[lt:]
		switch {
		case strings.HasPrefix(s, "<![CDATA["):
			end := strings.Index(s, "]]>")
			if end < 0 {
				out.WriteString(s)
				return out.String()
			}
			out.WriteString(escapeXMLText(s[9:end]))
			s = s[end+3:]
		case strings.HasPrefix(s, "<!--"):
			end := strings.Index(s, "-->")
			if end < 0 {
				out.WriteString(s)
				return out.String()
			}
			out.WriteString(s[:end+3])
			s = s[end+3:]
		case strings.HasPrefix(s, "<?"), strings.HasPrefix(s, "<!"),
			strings.HasPrefix(s, "</"):
			end := strings.IndexByte(s, '>')
			if end < 0 {
				out.WriteString(s)
				return out.String()
			}
			out.WriteString(s[:end+1])
			s = s[end+1:]
		default:
			tag, rest, ok := scanXMLTag(s)
			if !ok {
				out.WriteString(s)
				return out.String()
			}
			out.WriteString(tag)
			s = rest
		}
	}
	return out.String()
}

func escapeXMLText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// scanXMLTag parses one opening/self-closing tag at the
// start of s and renders it with attributes sorted by
// name. ok=false leaves the input untouched.
func scanXMLTag(s string) (string, string, bool) {
	i := 1
	for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' && s[i] != '/' {
		i++
	}
	if i == 1 {
		return "", s, false
	}
	name := s[1:i]
	type attr struct{ name, raw string }
	var attrs []attr
	selfClose := false
	for {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return "", s, false
		}
		if s[i] == '>' {
			i++
			break
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '>' {
			selfClose = true
			i += 2
			break
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' &&
			s[i] != '>' && s[i] != '/' {
			i++
		}
		if i == start {
			return "", s, false
		}
		attrName := s[start:i]
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i >= len(s) || s[i] != '"' && s[i] != '\'' {
				return "", s, false
			}
			quote := s[i]
			i++
			for i < len(s) && s[i] != quote {
				i++
			}
			if i >= len(s) {
				return "", s, false
			}
			i++
		}
		attrs = append(attrs, attr{attrName, s[start:i]})
	}
	sort.SliceStable(attrs, func(a, b int) bool {
		return attrs[a].name < attrs[b].name
	})
	var out strings.Builder
	out.WriteByte('<')
	out.WriteString(name)
	for _, a := range attrs {
		out.WriteByte(' ')
		out.WriteString(a.raw)
	}
	if selfClose {
		out.WriteString("/>")
	} else {
		out.WriteByte('>')
	}
	return out.String(), s[i:], true
}

// hasMoneySibling / isRecordTimeKey: a timestamp inside a
// financial record in a list ({"transactions":[{"amount":…,
// "timestamp":…}]}) is when the money moved — record
// content, not fetch bookkeeping. The money sibling is the
// context that separates it from a top-level fetch
// timestamp, which keeps masking.
func hasMoneySibling(keys []string) bool {
	for _, key := range keys {
		switch snakeKey(key) {
		case "amount", "balance", "price", "total", "debit",
			"credit", "charge", "payment", "cost", "fee":
			return true
		}
		if strings.HasSuffix(snakeKey(key), "_amount") ||
			strings.HasSuffix(snakeKey(key), "_balance") {
			return true
		}
	}
	return false
}

func isRecordTimeKey(key string) bool {
	switch snakeKey(key) {
	case "timestamp", "created_at", "time", "date",
		"occurred_at", "booked_at", "posted_at":
		return true
	}
	return false
}
