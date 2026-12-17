package soapguard

// Shared normalisation helpers (wave 51, sibling pattern):
// identity/method padding must not split aggregation or
// inject detail lines, browser URL spellings must not drop
// an exchange, and host spellings of one authority must
// group together.

import (
	"strconv"
	"strings"
	"unicode"
)

// normalizeLabel folds identity padding: controls become
// field breaks, zero-width characters drop, first field
// wins.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod drops whitespace/control/zero-width
// characters anywhere in the method and upper-cases it, so
// "P OST" aggregates with "POST" while "GET2" stays itself.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// browserURLSpelling rewrites a recorded URL the way a
// browser resolves it before Go parses it: tab/newline
// characters are stripped, backslashes are separators for
// http(s), and a percent-encoded host is decoded (Go's
// parser rejects escapes there outright, which would drop
// the exchange entirely).
func browserURLSpelling(raw string) string {
	raw = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(raw)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http:\\\\") || strings.HasPrefix(lower, "https:\\\\") {
		raw = strings.ReplaceAll(raw, "\\", "/")
	}
	return decodePercentHost(raw)
}

func decodePercentHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	decoded := ""
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded += string(rune(n))
				j += 2
				continue
			}
		}
		decoded += string(hostport[j])
	}
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest[end:]
}

// cleanSegment strips matrix parameters and control
// characters from one decoded path segment, so a session id
// or a decoded newline never reaches a template.
func cleanSegment(seg string) string {
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, seg)
}
