package fontguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: aggregation scopes to one origin
// (the same template on two origins pooled hits and
// identities), secret/comma/email identity labels redact
// with a hash suffix so distinct labels stay distinct,
// and Detail scrubs a hand-built Entry at the printing
// boundary. Frame qualifiers, where the package has JS
// shapes, are widened in the main patterns.

// normalizeLabel folds identity padding (fontguard had
// none: labels printed verbatim, empty labels listed).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func review28cContainsSecret(s string) bool {
	// Fullwidth spellings fold before judging.
	s = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
		"xoxr-", "xoxs-", "xoxe-", "-----begin", "password=",
		"passwd=", "token=", "secret=", "api_key=", "apikey=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.ContainsAny(s, ",;@") {
		return true
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func review28cLabel(label string) string {
	label = normalizeLabel(label)
	if label == "" {
		return ""
	}
	if review28cContainsSecret(label) || len([]rune(label)) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func review28cMethod(method string) string {
	if review28cContainsSecret(method) {
		return "{redacted}"
	}
	method = normalizeMethod(method)
	if method == "" {
		return ""
	}
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func review28cTemplate(template string) string {
	if i := strings.IndexAny(template, "?#"); i >= 0 {
		template = template[:i]
	}
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if j := strings.Index(seg, ";"); j >= 0 {
			seg = seg[:j]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		switch {
		case seg == "":
			parts[i] = ""
		case len([]rune(seg)) > 128 || review28cContainsSecret(seg):
			parts[i] = "{redacted}"
		default:
			parts[i] = models.FoldPathSegment(seg)
		}
	}
	return strings.Join(parts, "/")
}

func review28cShape(shape string) string {
	shape = strings.TrimSpace(shape)
	if shape == "" || len(shape) > 80 || review28cContainsSecret(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' ||
			strings.ContainsRune(" :_>.-+", r)) {
			return "{redacted}"
		}
	}
	return shape
}

// review28cCleanEntry scrubs every rendered field of a
// possibly hand-built entry.
func review28cCleanEntry(e Entry) Entry {
	e.Method = review28cMethod(e.Method)
	e.Template = review28cTemplate(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	seen := map[string]bool{}
	ids := []string{}
	for _, id := range e.Identities {
		if cleaned := review28cLabel(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			ids = append(ids, cleaned)
			if len(ids) == 64 {
				break
			}
		}
	}
	e.Identities = ids
	seenStatus := map[int]bool{}
	statuses := []int{}
	for _, s := range e.Statuses {
		if s >= 100 && s <= 599 && !seenStatus[s] {
			seenStatus[s] = true
			statuses = append(statuses, s)
			if len(statuses) == 64 {
				break
			}
		}
	}
	e.Statuses = statuses
	shapes := []string{}
	seenShape := map[string]bool{}
	for _, shape := range e.Shapes {
		shape = review28cShape(shape)
		if seenShape[shape] {
			continue
		}
		seenShape[shape] = true
		shapes = append(shapes, shape)
		if len(shapes) == 64 {
			break
		}
	}
	e.Shapes = shapes
	return e
}

// review28cOriginKey scopes aggregation to one origin;
// never rendered. Case, a trailing dot, fullwidth host
// letters, punycode (punycode folding below) and the
// default port fold.
func review28cOriginKey(page *url.URL) string {
	host := strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3002 || r == 0xff61 {
			return '.'
		}
		return r
	}, page.Hostname())
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	host = review28cDecodePunycodeHosts(host)
	scheme := strings.ToLower(page.Scheme)
	port := strings.TrimLeft(page.Port(), "0")
	if (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") {
		port = ""
	}
	return scheme + "|" + host + "|" + port
}

// Review 2026-12-28c: punycode folding for origin keys.
// The unicode and xn-- spellings of one host are one
// origin; a homoglyph host decodes to its own unicode
// label and stays distinct from the Latin host it
// imitates. Malformed xn-- labels compare as spelled.

func review28cDecodePunycodeHosts(host string) string {
	if !strings.Contains(host, "xn--") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := review28cDecodePunycodeLabel(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
}

// review28cDecodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func review28cDecodePunycodeLabel(input string) (string, bool) {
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
