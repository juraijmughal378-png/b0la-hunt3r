package loginthrottle

import (
	"net"
	"strconv"
	"strings"
)

// foldExtraLetter folds mathematical alphanumeric, circled,
// parenthesised, squared, regional-indicator, small-cap and
// modifier letters to the ASCII letter they imitate
// (2026-12-26 wave-6, sibling parity): a disguised spelling
// must judge and aggregate like the plain one.
func foldExtraLetter(r rune) (rune, bool) {
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	case r >= 0x1f130 && r <= 0x1f149:
		return 'A' + r - 0x1f130, true
	case r >= 0x1f150 && r <= 0x1f169:
		return 'A' + r - 0x1f150, true
	case r >= 0x1f170 && r <= 0x1f189:
		return 'A' + r - 0x1f170, true
	case r >= 0x1f1e6 && r <= 0x1f1ff:
		return 'A' + r - 0x1f1e6, true
	}
	if folded, ok := smallCapModifier[r]; ok {
		return folded, true
	}
	return r, false
}

var smallCapModifier = map[rune]rune{
	'ᴀ': 'a', 'ᴃ': 'B', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z', 'ʰ': 'h', 'ʲ': 'j', 'ʳ': 'r', 'ʷ': 'w', 'ʸ': 'y',
	'ˡ': 'l', 'ˢ': 's', 'ˣ': 'x', 'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c',
	'ᵈ': 'd', 'ᵉ': 'e', 'ᵍ': 'g', 'ᵏ': 'k', 'ᵐ': 'm', 'ⁿ': 'n',
	'ᵒ': 'o', 'ᵖ': 'p', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'µ': 'u',
}

// atonHost canonicalises inet_aton loopback/host spellings
// (127.1, 2130706433, 0x7f000001, 0177.0.0.1) to the dotted
// quad, so one origin does not split across spellings
// (2026-12-26 wave-6). Non-aton names return unchanged.
func atonHost(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) > 4 {
		return name
	}
	vals := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return name
		}
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
			v, err = strconv.ParseUint(part[2:], 16, 32)
		case len(part) > 1 && part[0] == '0':
			v, err = strconv.ParseUint(part, 8, 32)
		default:
			for _, c := range part {
				if c < '0' || c > '9' {
					return name
				}
			}
			v, err = strconv.ParseUint(part, 10, 32)
		}
		if err != nil {
			return name
		}
		vals = append(vals, v)
	}
	// aton packing: last part fills the remaining bytes.
	n := len(vals)
	for i := 0; i < n-1; i++ {
		if vals[i] > 255 {
			return name
		}
	}
	if vals[n-1] >= uint64(1)<<(8*(5-n)) {
		return name
	}
	addr := vals[n-1]
	for i := 0; i < n-1; i++ {
		addr |= vals[i] << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).String()
}

// foldLookalikes folds fullwidth, homoglyph, math/small-cap
// spellings to the plain form and drops format characters
// (2026-12-26 wave-6).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x2069 ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		if folded, ok := methodHomoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		return r
	}, s)
}
