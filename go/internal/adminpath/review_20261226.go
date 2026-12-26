package adminpath

import "strings"

// Wave-8 (2026-12-26) extra-letter folding: math alphanumeric,
// circled/parenthesised/squared/regional letters, small caps and
// modifier letters render as the ASCII letter they imitate, and
// combining marks ride on a base letter without changing the word
// a folding framework routes on. None of these folded before, so
// a disguised segment/method/identity/field evaded judgement or
// split aggregation.
var smallCapFold = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z', 'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e',
	'ᶠ': 'f', 'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j', 'ᵏ': 'k',
	'ˡ': 'l', 'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o', 'ᵖ': 'p', 'ʳ': 'r',
	'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x',
	'ʸ': 'y', 'ᶻ': 'z', 'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D', 'ᴱ': 'E',
	'ᴳ': 'G', 'ᴴ': 'H', 'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L',
	'ᴹ': 'M', 'ᴺ': 'N', 'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T',
	'ᵁ': 'U', 'ⱽ': 'V', 'ᵂ': 'W', 'օ': 'o',
}

// extraFoldRune folds one extra-letter rune; combining marks
// fold to -1 (dropped). ok=false leaves the rune alone.
func extraFoldRune(r rune) (rune, bool) {
	switch {
	case r >= 0x0300 && r <= 0x036f || r >= 0x1ab0 && r <= 0x1aff ||
		r >= 0x1dc0 && r <= 0x1dff || r >= 0x20d0 && r <= 0x20ff ||
		r >= 0xfe20 && r <= 0xfe2f:
		return -1, true
	case r >= 0x24b6 && r <= 0x24cf: // circled A-Z
		return 'A' + (r - 0x24b6), true
	case r >= 0x24d0 && r <= 0x24e9: // circled a-z
		return 'a' + (r - 0x24d0), true
	case r >= 0x249c && r <= 0x24b5: // parenthesised a-z
		return 'a' + (r - 0x249c), true
	case r >= 0x1f130 && r <= 0x1f149: // squared A-Z
		return 'A' + (r - 0x1f130), true
	case r >= 0x1f150 && r <= 0x1f169: // negative squared A-Z
		return 'A' + (r - 0x1f150), true
	case r >= 0x1f170 && r <= 0x1f189: // negative circled A-Z
		return 'A' + (r - 0x1f170), true
	case r >= 0x1f1e6 && r <= 0x1f1ff: // regional indicators
		return 'A' + (r - 0x1f1e6), true
	case r >= 0x2460 && r <= 0x2468: // circled 1-9
		return '1' + (r - 0x2460), true
	case r == 0x24ea:
		return '0', true
	}
	for _, start := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0, 0x1d504,
		0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4, 0x1d608, 0x1d63c,
		0x1d670,
	} {
		if r >= start && r < start+52 {
			if r < start+26 {
				return 'A' + (r - start), true
			}
			return 'a' + (r - start - 26), true
		}
	}
	for _, start := range []rune{0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6} {
		if r >= start && r < start+10 {
			return '0' + (r - start), true
		}
	}
	if folded, ok := smallCapFold[r]; ok {
		return folded, true
	}
	return r, false
}

var ligatureFold = strings.NewReplacer(
	"ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl", "ﬃ", "ffi", "ﬄ", "ffl",
	"ﬅ", "st", "ﬆ", "st",
)

// foldExtraLetters folds extra-letter spellings (see above) and
// ligatures, leaving everything else untouched.
func foldExtraLetters(s string) string {
	s = ligatureFold.Replace(s)
	return strings.Map(func(r rune) rune {
		if folded, ok := extraFoldRune(r); ok {
			return folded
		}
		return r
	}, s)
}

// foldHostName canonicalises a host for grouping: fullwidth and
// format spellings fold and punycode labels decode to the unicode
// host they name, so xn--mnchen-3ya.test and münchen.test are one
// origin. Homograph letters do NOT fold: a Cyrillic-е host is a
// different origin from the Latin host it imitates, and pooling
// them fabricates a shared surface (2026-12-26).
func foldHostName(host string) string {
	host = strings.Map(func(r rune) rune {
		switch {
		case r == 0x3002 || r == 0xff61:
			return '.'
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x206f ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		return r
	}, host)
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if decoded, ok := decodePunycodeLabel(label); ok {
			labels[i] = decoded
		}
	}
	return strings.Join(labels, ".")
}

// decodePunycodeLabel decodes one xn-- label (RFC 3492) so it
// groups with its unicode spelling. Malformed labels stay as-is.
func decodePunycodeLabel(label string) (string, bool) {
	if len(label) < 5 || !strings.EqualFold(label[:4], "xn--") {
		return label, false
	}
	input := label[4:]
	output := []rune{}
	rest := input
	if i := strings.LastIndex(input, "-"); i >= 0 {
		for _, r := range input[:i] {
			if r > 0x7f {
				return label, false
			}
			output = append(output, r)
		}
		rest = input[i+1:]
	}
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	digit := func(c byte) (int, bool) {
		switch {
		case c >= 'a' && c <= 'z':
			return int(c - 'a'), true
		case c >= 'A' && c <= 'Z':
			return int(c - 'A'), true
		case c >= '0' && c <= '9':
			return int(c-'0') + 26, true
		}
		return 0, false
	}
	n, i, bias := 128, 0, 72
	for idx := 0; idx < len(rest); {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(rest) {
				return label, false
			}
			d, ok := digit(rest[idx])
			idx++
			if !ok {
				return label, false
			}
			i += d * w
			if i < 0 || i > 1<<30 {
				return label, false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if d < t {
				break
			}
			w *= base - t
			if w > 1<<30 {
				return label, false
			}
		}
		outLen := len(output) + 1
		bias = adapt(i-oldi, outLen, oldi == 0)
		if i/outLen > 0x10ffff-128 {
			return label, false
		}
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff {
			return label, false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return string(output), true
}

// idLikeSegment reports an identifier value riding in a route
// segment (usr_41, doc-9, 42.json): it must fold to {id} in a
// template, not print and split aggregation per object.
func idLikeSegment(seg string) bool {
	if i := strings.IndexAny(seg, "_-"); i > 0 && i < len(seg)-1 {
		head, tail := seg[:i], seg[i+1:]
		letters, digits := true, true
		for _, r := range head {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				letters = false
			}
		}
		for _, r := range tail {
			if r < '0' || r > '9' {
				digits = false
			}
		}
		if letters && digits {
			return true
		}
	}
	if i := strings.Index(seg, "."); i > 0 && i < len(seg)-1 {
		digits := true
		for _, r := range seg[:i] {
			if r < '0' || r > '9' {
				digits = false
			}
		}
		if digits {
			return true
		}
	}
	return false
}

// atonLoopback reports inet_aton loopback spellings (127.1,
// 2130706433, 0x7f000001, 0177.0.0.1) so they group with
// localhost instead of splitting one origin (2026-12-26).
func atonLoopback(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return false
		}
		base, digits := 10, part
		switch {
		case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		if digits == "" {
			nums[i] = 0
			continue
		}
		var n uint64
		for _, c := range digits {
			var d uint64
			switch {
			case c >= '0' && c <= '9':
				d = uint64(c - '0')
			case c >= 'a' && c <= 'f':
				d = uint64(c-'a') + 10
			case c >= 'A' && c <= 'F':
				d = uint64(c-'A') + 10
			default:
				return false
			}
			if d >= uint64(base) {
				return false
			}
			n = n*uint64(base) + d
			if n > 0xffffffff {
				return false
			}
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return addr>>24 == 127
}
