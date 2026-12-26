package upload

import (
	"net/url"
	"strings"
)

// foldDisguisedLetters folds letter spellings that read as
// plain ASCII to a reviewer — mathematical alphanumeric
// (bold/italic/script/fraktur/double-struck/sans/mono),
// circled, parenthesised, small-cap, modifier and
// fullwidth forms — so a disguised method, parameter or
// field name judges/groups like the plain spelling
// (review 2026-12-26). Reserved code points inside the
// mathematical blocks keep their offset, so block
// arithmetic is exact for every allocated letter.
func foldDisguisedLetters(s string) string {
	return strings.Map(foldDisguisedRune, s)
}

func foldDisguisedRune(r rune) rune {
	switch {
	case r >= 0x1d400 && r <= 0x1d6a3:
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9: // circled smalls
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5: // parenthesised smalls
		return 'a' + r - 0x249c
	case r >= 0xff01 && r <= 0xff5e: // fullwidth
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	}
	if folded, ok := smallCapModifier[r]; ok {
		return folded
	}
	return r
}

// smallCapModifier maps small-cap and modifier/superscript
// letters to the letter they imitate.
var smallCapModifier = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ʀ': 'r', 'ꜱ': 's',
	'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D', 'ᴱ': 'E', 'ᴳ': 'G', 'ᴴ': 'H',
	'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L', 'ᴹ': 'M', 'ᴺ': 'N',
	'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T', 'ᵁ': 'U', 'ⱽ': 'V',
	'ᵂ': 'W',
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e', 'ᶠ': 'f',
	'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j', 'ᵏ': 'k', 'ˡ': 'l',
	'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o', 'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's',
	'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y',
	'ᶻ': 'z',
}

// identityLeakShaped reports labels that are values, not
// names: an email address (dotless domains included), a
// credential pair (name=value / name:value), a
// comma-forged identity list, or a known secret prefix
// the older prefix lists missed (review 2026-12-26).
func identityLeakShaped(label string) bool {
	if strings.ContainsAny(label, "@=:,") {
		return true
	}
	lowered := strings.ToLower(label)
	for _, prefix := range []string{
		"whsec_", "npm_", "hf_", "glpat-", "pypi-",
		"dop_v1_", "shpat_", "xoxe-",
	} {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	return false
}

// clampHits keeps a hand-built entry from printing a
// negative hit count.
func clampHits(hits int) int {
	if hits < 0 {
		return 0
	}
	return hits
}

// dedupeStatuses drops duplicate statuses from a
// hand-built entry, preserving order.
func dedupeStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, status := range statuses {
		if !seen[status] {
			seen[status] = true
			out = append(out, status)
		}
	}
	return out
}

// decodePunycodeHosts rewrites xn-- labels to the unicode
// label they encode, so punycode and unicode spellings of
// one host group as one origin (review 2026-12-26;
// redirect sibling decoder).
func decodePunycodeHosts(host string) string {
	if !strings.Contains(host, "xn--") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := decodePunycodeLabel(label[4:]); ok {
				labels[i] = decoded
			}
		}
	}
	return strings.Join(labels, ".")
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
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

var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// parseRecordedURL parses a recorded request URL the way
// a browser resolves it: tab/newline bytes stripped,
// backslashes are slashes before the query for http(s),
// and a percent-encoded host decodes before resolution
// (review 2026-12-26; redirect sibling). Without this a
// backslash- or percent-spelled upload URL was dropped
// whole.
func parseRecordedURL(raw string) (*url.URL, error) {
	clean := wsStripReplacer.Replace(strings.TrimSpace(raw))
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			head, tail := clean, ""
			if j := strings.IndexAny(clean, "?#"); j >= 0 {
				head, tail = clean[:j], clean[j:]
			}
			clean = scheme + strings.ReplaceAll(head[i:], "\\", "/") + tail
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	start := -1
	if strings.HasPrefix(clean, "//") {
		start = 2
	} else if i := strings.Index(clean, "://"); i > 0 {
		start = i + 3
	}
	if start < 0 {
		return nil, err
	}
	rest := clean[start:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return nil, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == '_' || r == ':' || r == '[' || r == ']' || r > 127) {
			return nil, err
		}
	}
	return url.Parse(clean[:start] + userinfo + decoded + suffix)
}
