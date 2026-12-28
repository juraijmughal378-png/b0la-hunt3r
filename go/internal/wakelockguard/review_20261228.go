package wakelockguard

import (
	"strings"
	"unicode"
)

// Review 2026-12-28: canonicalise a host by IDNA spelling
// only — fullwidth forms, ideographic dots, punycode —
// so spellings of one host aggregate. The previous
// reviewFoldString also folded homoglyphs, pooling a
// Cyrillic-lookalike host with the ASCII host it mimics,
// which is a different origin. Grouping-only, never
// rendered.
func reviewCanonicalHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch r {
		case '。', '．', '｡':
			return '.'
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(host, "xn--") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := reviewDecodePunycode(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
}

// reviewDecodePunycode decodes one xn-- label body
// (RFC 3492), bounded and total.
func reviewDecodePunycode(input string) (string, bool) {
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
