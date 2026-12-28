package shareguard

import (
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Review 2026-12-28: aggregation scopes to one origin.
// The key was method+template+verdict only, so two
// origins pooled hits and identities into one entry.
// The origin key is grouping-only, never rendered:
// scheme and host fold the way a browser reads them
// (case, trailing dot, fullwidth/ideographic dots,
// punycode labels), a scheme-default port drops, and a
// non-default port stays part of the origin.
func review28OriginKey(page *url.URL) string {
	scheme := strings.ToLower(page.Scheme)
	host := review28DecodeHost(strings.TrimSuffix(
		strings.ToLower(foldHost(page.Hostname())), "."))
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := page.Port()
	if n, err := strconv.Atoi(port); err == nil {
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

// review28DecodeHost decodes each xn-- label of an
// already lower-cased host; a label that does not decode
// to a plain host label keeps its spelling. Homoglyph
// hosts stay distinct.
func review28DecodeHost(host string) string {
	if !strings.Contains(host, "xn--") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := review28DecodePunycode(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
}

// review28DecodePunycode decodes one xn-- label body
// (RFC 3492), bounded and total, rejecting results that
// are not plain host labels.
func review28DecodePunycode(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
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
	if len(output) == 0 {
		return "", false
	}
	for _, r := range output {
		if r < 0x80 {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", false
			}
		} else if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.IsSpace(r) {
			return "", false
		}
	}
	return strings.ToLower(string(output)), true
}
