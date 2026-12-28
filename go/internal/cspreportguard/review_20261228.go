package cspreportguard

import (
	"net/url"
	"strings"
)

// 2026-12-28 wave G audit: this package missed the
// 2026-12-25/26 sibling sweeps. The helpers below are
// the cspguard shapes, kept in step deliberately:
// disguised-letter folding, credential-prefixed values,
// punycode host identity, header-name drift, origin-
// scoped aggregation and percent-encoded page hosts.

// foldExtraDisguise folds small-cap, letterlike and
// modifier-letter spellings to the ASCII letter they
// render as (2026-12-26 review): a disguised identity
// twin fabricated a second identity, and a disguised
// parameter/category/header label evaded judgement.
// Labels only — hosts use the IDNA fold, never this.
func foldExtraDisguise(r rune) (rune, bool) {
	switch r {
	case 0x00b5:
		return 'u', true
	case 0x0251:
		return 'a', true
	case 0x0261:
		return 'g', true
	case 0x0262:
		return 'g', true
	case 0x026a:
		return 'i', true
	case 0x0274:
		return 'n', true
	case 0x0280:
		return 'r', true
	case 0x028f:
		return 'y', true
	case 0x0299:
		return 'b', true
	case 0x029c:
		return 'h', true
	case 0x029f:
		return 'l', true
	case 0x02b0:
		return 'h', true
	case 0x02b2:
		return 'j', true
	case 0x02b3:
		return 'r', true
	case 0x02b7:
		return 'w', true
	case 0x02b8:
		return 'y', true
	case 0x02e1:
		return 'l', true
	case 0x02e2:
		return 's', true
	case 0x02e3:
		return 'x', true
	case 0x0585:
		return 'o', true
	case 0x1d00:
		return 'a', true
	case 0x1d04:
		return 'c', true
	case 0x1d05:
		return 'd', true
	case 0x1d07:
		return 'e', true
	case 0x1d0a:
		return 'j', true
	case 0x1d0b:
		return 'k', true
	case 0x1d0d:
		return 'm', true
	case 0x1d0f:
		return 'o', true
	case 0x1d18:
		return 'p', true
	case 0x1d1b:
		return 't', true
	case 0x1d1c:
		return 'u', true
	case 0x1d20:
		return 'v', true
	case 0x1d21:
		return 'w', true
	case 0x1d22:
		return 'z', true
	case 0x1d2c:
		return 'A', true
	case 0x1d2e:
		return 'B', true
	case 0x1d30:
		return 'D', true
	case 0x1d31:
		return 'E', true
	case 0x1d33:
		return 'G', true
	case 0x1d34:
		return 'H', true
	case 0x1d35:
		return 'I', true
	case 0x1d36:
		return 'J', true
	case 0x1d37:
		return 'K', true
	case 0x1d38:
		return 'L', true
	case 0x1d39:
		return 'M', true
	case 0x1d3a:
		return 'N', true
	case 0x1d3c:
		return 'O', true
	case 0x1d3e:
		return 'P', true
	case 0x1d3f:
		return 'R', true
	case 0x1d40:
		return 'T', true
	case 0x1d41:
		return 'U', true
	case 0x1d42:
		return 'W', true
	case 0x1d43:
		return 'a', true
	case 0x1d47:
		return 'b', true
	case 0x1d48:
		return 'd', true
	case 0x1d49:
		return 'e', true
	case 0x1d4d:
		return 'g', true
	case 0x1d4f:
		return 'k', true
	case 0x1d50:
		return 'm', true
	case 0x1d52:
		return 'o', true
	case 0x1d56:
		return 'p', true
	case 0x1d57:
		return 't', true
	case 0x1d58:
		return 'u', true
	case 0x1d65:
		return 'v', true
	case 0x1d9c:
		return 'c', true
	case 0x1da0:
		return 'f', true
	case 0x1dbb:
		return 'z', true
	case 0x2071:
		return 'i', true
	case 0x207f:
		return 'n', true
	case 0x2102:
		return 'C', true
	case 0x210a:
		return 'g', true
	case 0x210b:
		return 'H', true
	case 0x210c:
		return 'H', true
	case 0x210d:
		return 'H', true
	case 0x210e:
		return 'h', true
	case 0x2110:
		return 'I', true
	case 0x2111:
		return 'I', true
	case 0x2112:
		return 'L', true
	case 0x2113:
		return 'l', true
	case 0x2115:
		return 'N', true
	case 0x2119:
		return 'P', true
	case 0x211a:
		return 'Q', true
	case 0x211b:
		return 'R', true
	case 0x211c:
		return 'R', true
	case 0x211d:
		return 'R', true
	case 0x2124:
		return 'Z', true
	case 0x2128:
		return 'Z', true
	case 0x212c:
		return 'B', true
	case 0x212d:
		return 'C', true
	case 0x212e:
		return 'e', true
	case 0x212f:
		return 'e', true
	case 0x2130:
		return 'E', true
	case 0x2131:
		return 'F', true
	case 0x2133:
		return 'M', true
	case 0x2134:
		return 'o', true
	case 0x2c7d:
		return 'V', true
	case 0xa730:
		return 'f', true
	case 0xa731:
		return 's', true
	}
	return r, false
}

// credentialValueShaped reports whether a value half is
// long/digit-bearing enough to be a credential rather
// than an ordinary route word (reset, refresh, manager).
func credentialValueShaped(value string) bool {
	alnum, digit := 0, false
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			alnum, digit = alnum+1, true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			alnum++
		}
	}
	return alnum >= 8 || alnum >= 6 && digit
}

// credentialPrefixedValue reports whether s is a
// credential name glued to a value by - or _
// (token-abcdefghij, access-token-abcdefghij,
// client_secret-abcdefghij), whose value half must not
// print as route/host structure. Short word values
// (password-reset, access-token-refresh) and hyphenated
// word chains (password-reset-confirmation) are
// ordinary route words and stay.
func credentialPrefixedValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '-' && s[i] != '_' {
			continue
		}
		left, value := s[:i], s[i+1:]
		if left == "" || value == "" ||
			strings.ContainsAny(value, "-_") {
			continue
		}
		if !isCredentialSegmentName(left) &&
			!strings.EqualFold(left, "bearer") {
			continue
		}
		if credentialValueShaped(value) {
			return true
		}
	}
	return false
}

// credentialNameValue reports whether s spells a
// credential name followed by its value as separate
// words (token abcdefghij, password: huntersecret),
// whose value half must not print as identity/route
// structure. Role labels (token manager) stay.
func credentialNameValue(s string) bool {
	fields := strings.Fields(s)
	for i := 0; i+1 < len(fields); i++ {
		name := strings.Trim(fields[i], ":=")
		if !isCredentialSegmentName(name) &&
			!strings.EqualFold(name, "bearer") {
			continue
		}
		value := strings.Trim(fields[i+1], ":=")
		if !strings.ContainsAny(value, "-_") &&
			credentialValueShaped(value) {
			return true
		}
	}
	return false
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492), frameguard parity: the punycode and
// unicode spellings of one host are one origin, while
// a homograph host stays a different origin. Bounded
// and total: malformed input reports false.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// normalizeHeaderName folds recorder drift in a header
// name: lookalike/small-cap letters, unicode hyphens,
// stray internal whitespace and a trailing colon name
// the same header. Underscore stays a different header.
func normalizeHeaderName(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 0x2010 && r <= 0x2015 || r == 0x2212:
			return '-'
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
			r == 0x00a0 || r >= 0x2000 && r <= 0x200a ||
			r == 0x202f || r == 0x205f || r == 0x3000:
			return '-'
		}
		return r
	}, foldLookalikes(name))
	name = strings.TrimRight(strings.ToLower(name), ":")
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	return strings.Trim(name, "-")
}

// isCredentialSegmentName reports whether a segment name
// is a credential name, compound spellings included
// (client_secret, access-token, sessionKey); ordinary
// words ending in -key (monkey) stay route structure.
func isCredentialSegmentName(name string) bool {
	if credentialSegmentNames[strings.ToLower(name)] {
		return true
	}
	norm := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(foldLookalikes(name)))
	for _, suffix := range []string{"token", "secret", "password",
		"passwd", "credential", "credentials", "apikey",
		"privatekey", "sessionid", "auth"} {
		if strings.HasSuffix(norm, suffix) && len(norm) > len(suffix) {
			return true
		}
	}
	if strings.HasSuffix(norm, "key") && len(norm) > 3 {
		switch norm {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}

// isUserPasswordSegment reports whether a segment is a
// user:password-shaped colon pair whose password half
// must not print merely because the user half is not a
// known credential name (alice:huntersecret). Short
// route pairs (en:us) and digit-led pairs (42:cancel)
// stay route structure.
func isUserPasswordSegment(seg string) bool {
	left, right, ok := strings.Cut(seg, ":")
	if !ok || left == "" || right == "" ||
		strings.ContainsAny(right, "-_") {
		return false
	}
	leftDigits := true
	for _, r := range left {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
		if r < '0' || r > '9' {
			leftDigits = false
		}
	}
	if leftDigits {
		return false
	}
	alnum, digit := 0, false
	for _, r := range right {
		switch {
		case r >= '0' && r <= '9':
			alnum, digit = alnum+1, true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			alnum++
		default:
			return false
		}
	}
	return alnum >= 8 || alnum >= 6 && digit
}

// originKey scopes aggregation to one origin: the
// template is path-only, so without it the same path on
// different hosts/schemes pooled hits and identities.
// The key is never printed.
func originKey(page *url.URL) string {
	return strings.ToLower(page.Scheme) + "|" +
		canonicalHost(page.Hostname()) + "|" + effectivePort(page)
}

// decodeHostAuthority percent-decodes the host part of
// an authority when the result stays host-shaped
// (cspguard parity): a browser resolves %61.test as
// a.test, Go's url.Parse rejects it outright.
func decodeHostAuthority(authorityAndTail string) string {
	authority, tail := authorityAndTail, ""
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority, tail = authority[:i], authority[i:]
	}
	userinfo, hostport := "", authority
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, hostport = authority[:i+1], authority[i+1:]
	}
	if strings.HasPrefix(hostport, "[") {
		return authorityAndTail
	}
	host, port := hostport, ""
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		host, port = hostport[:i], hostport[i:]
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == host {
		return authorityAndTail
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '.' ||
			r == '_' || r > 127) {
			return authorityAndTail
		}
	}
	return userinfo + decoded + port + tail
}
