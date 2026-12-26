package corspreflight

import "strings"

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

// credentialPrefixedValue reports whether s is a
// credential name glued to a value by - or _
// (token-abcdefghij, password-hunter2secret), whose
// value half must not print as route/host structure.
// Short word values (password-reset, token-refresh)
// are ordinary route words and stay (2026-12-26).
func credentialPrefixedValue(s string) bool {
	i := strings.IndexAny(s, "-_")
	if i <= 0 {
		return false
	}
	switch strings.ToLower(s[:i]) {
	case "token", "secret", "password", "passwd",
		"credential", "credentials", "bearer", "apikey",
		"privatekey", "sessionid":
	default:
		return false
	}
	value := s[i+1:]
	if strings.ContainsAny(value, "-_") {
		// Hyphenated word chains are route structure
		// (password-reset-confirmation, pinned wave15).
		return false
	}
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

// canonicalOriginHost folds a host for origin identity:
// punycode labels decode, IP literals canonicalise.
// Homoglyph/math-letter hosts are NOT folded to the
// Latin host they imitate (2026-12-26).
func canonicalOriginHost(host string) string {
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// foldHostIDNA folds a host the way a browser URL
// parser does: fullwidth, unicode full stops and
// format characters. Homoglyph/math-letter hosts are
// different origins and must not pool with the Latin
// host they imitate (2026-12-26).
func foldHostIDNA(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		case isFormatRune(r):
			return -1
		}
		return r
	}, s)
}
