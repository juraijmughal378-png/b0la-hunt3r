package sri

import "strings"

// foldDisguisedRune folds mathematical alphanumeric,
// circled/parenthesised and letterlike/small-cap letters
// to the ASCII letter they render as (2026-12-25 guard
// sample 4). Identity/method/template labels only: a
// disguised host is a different host a browser resolves,
// so host canonicalisation must not use this fold.
func foldDisguisedRune(r rune) rune {
	switch {
	case r >= 0x1d400 && r < 0x1d6a4: // math A-Z/a-z blocks of 52
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	case r >= 0x1d7ce && r < 0x1d800: // math digit blocks of 10
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9: // circled smalls
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5: // parenthesised smalls
		return 'a' + r - 0x249c
	case r >= 0x2460 && r <= 0x2468: // circled digits 1-9
		return '1' + r - 0x2460
	case r >= 0x2474 && r <= 0x247c: // parenthesised digits 1-9
		return '1' + r - 0x2474
	case r == 0x24ea:
		return '0'
	}
	switch r {
	case '\u2102', '\u210d', '\u2115', '\u2119', '\u211a', '\u211d', '\u2124':
		return map[rune]rune{'\u2102': 'C', '\u210d': 'H', '\u2115': 'N',
			'\u2119': 'P', '\u211a': 'Q', '\u211d': 'R', '\u2124': 'Z'}[r]
	case '\u212c', '\u2130', '\u2131', '\u210b', '\u2110', '\u2112',
		'\u2133', '\u211b', '\u212d', '\u210c', '\u2111', '\u211c', '\u2128':
		return map[rune]rune{'\u212c': 'B', '\u2130': 'E', '\u2131': 'F',
			'\u210b': 'H', '\u2110': 'I', '\u2112': 'L', '\u2133': 'M',
			'\u211b': 'R', '\u212d': 'C', '\u210c': 'H', '\u2111': 'I',
			'\u211c': 'R', '\u2128': 'Z'}[r]
	case '\u212f', '\u210a', '\u2134', '\u210e', '\u2113':
		return map[rune]rune{'\u212f': 'e', '\u210a': 'g', '\u2134': 'o',
			'\u210e': 'h', '\u2113': 'l'}[r]
	case '\u1d00', '\u0299', '\u1d04', '\u1d05', '\u1d07', '\u0262',
		'\u029c', '\u026a', '\u1d0a', '\u1d0b', '\u029f', '\u1d0d',
		'\u0274', '\u1d0f', '\u1d18', '\u0280', '\ua731', '\u1d1b',
		'\u1d1c', '\u1d20', '\u1d21', '\u028f', '\u1d22', '\u0251',
		'\u0261', '\u00b5', '\u0585':
		return map[rune]rune{
			'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
			'\u1d07': 'e', '\u0262': 'g', '\u029c': 'h', '\u026a': 'i',
			'\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l', '\u1d0d': 'm',
			'\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p', '\u0280': 'r',
			'\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v',
			'\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z', '\u0251': 'a',
			'\u0261': 'g', '\u00b5': 'u', '\u0585': 'o'}[r]
	}
	return r
}

func foldDisguisedString(s string) string {
	return strings.Map(foldDisguisedRune, s)
}

// signalOnlyDetail guarantees every rendered verdict —
// loud or quiet — is worded as a signal, not a finding
// (2026-12-25 guard sample 4).
func signalOnlyDetail(detail string) string {
	if strings.Contains(detail, "signal only") {
		return detail
	}
	return detail + " \u2014 signal only: inventory, not a confirmed finding"
}

// originKey scopes aggregation to one origin
// (2026-12-25 guard sample 4). Never rendered.
func originKey(raw string) string {
	page, err := parseURLLoose(raw)
	if err != nil || page.Host == "" {
		return ""
	}
	scheme := strings.ToLower(page.Scheme)
	port := effectivePort(page)
	if scheme == "https" && port == 443 ||
		scheme == "http" && port == 80 {
		port = 0
	}
	return scheme + "|" + canonicalHost(page.Hostname()) +
		"|" + itoaPort(port)
}

func itoaPort(port int) string {
	if port == 0 {
		return ""
	}
	digits := ""
	for port > 0 {
		digits = string(rune('0'+port%10)) + digits
		port /= 10
	}
	return digits
}
