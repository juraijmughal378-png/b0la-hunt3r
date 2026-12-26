package dirlisting

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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
	'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D', 'ᴱ': 'E', 'ᴳ': 'G', 'ᴴ': 'H', 'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L', 'ᴹ': 'M', 'ᴺ': 'N', 'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T', 'ᵁ': 'U', 'ⱽ': 'V', 'ᵂ': 'W',
}

// foldExtraDigit folds mathematical and circled digits
// to the ASCII digit they imitate (2026-12-26 wave-7).
func foldExtraDigit(r rune) (rune, bool) {
	switch {
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10, true
	case r >= 0x2460 && r <= 0x2468:
		return '1' + r - 0x2460, true
	case r == 0x24ea:
		return '0', true
	case r >= 0x0660 && r <= 0x0669:
		return '0' + r - 0x0660, true
	case r >= 0x06f0 && r <= 0x06f9:
		return '0' + r - 0x06f0, true
	}
	return r, false
}

// isCombiningMark reports combining diacritical marks:
// "pass\u0301word" renders as the plain word and must
// judge as it (2026-12-26 wave-7).
func isCombiningMark(r rune) bool {
	return r >= 0x0300 && r <= 0x036f ||
		r >= 0x1ab0 && r <= 0x1aff ||
		r >= 0x1dc0 && r <= 0x1dff ||
		r >= 0x20d0 && r <= 0x20ff ||
		r >= 0xfe20 && r <= 0xfe2f
}

// foldDisguiseRunes folds fullwidth, mathematical,
// circled, squared, small-cap and modifier spellings to
// ASCII and drops combining marks, so a disguised word
// judges and aggregates like the plain one.
func foldDisguiseRunes(s string) string {
	return strings.Map(func(r rune) rune {
		if isCombiningMark(r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3000 {
			return ' '
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if folded, ok := foldExtraDigit(r); ok {
			return folded
		}
		return r
	}, s)
}

// shortIDSegment reports ID-shaped path segments
// (usr_41, 42.json, -42, doc-9) that fold to {id} in a
// template instead of printing verbatim (2026-12-26
// wave-7, sibling parity).
func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") ||
		strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

var homoglyphLetters = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// scrubTemplate re-renders a (possibly hand-built)
// template safe for Detail: secret/email segments
// redacted, ID segments folded (2026-12-26 wave-7).
func scrubTemplate(template string) string {
	parts := []string{}
	for _, seg := range strings.Split(template, "/") {
		seg = foldDisguiseRunes(seg)
		switch {
		case seg == "":
		case seg == "{id}" || seg == "{redacted}":
			parts = append(parts, seg)
		case secretShapedLabel(seg):
			parts = append(parts, "{redacted}")
		case isIDShaped(seg) || shortIDSegment(seg):
			parts = append(parts, "{id}")
		default:
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(parts, "/")
}

// contentTypeValue reads Content-Type under any
// disguised header-name spelling, so a text/plain
// payload quoting listing markup cannot pose as a
// served listing behind a fullwidth name.
func contentTypeValue(headers []models.HeaderRecord) (string, bool) {
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(
			foldDisguiseRunes(h.Name)))
		if h.Present && name == "content-type" && h.Value != "" {
			return h.Value, true
		}
	}
	return "", false
}
