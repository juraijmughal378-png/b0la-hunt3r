package jsonpguard

import "strings"

// Wave-9 review 2026-12-26: mathematical/circled/
// small-cap identity and method spellings fold like the
// guard packages hardened 2026-12-25. Applied to labels,
// methods and segments only — originOf keeps
// foldLookalikes so a disguised host stays a distinct
// origin.

// foldExtraRune folds mathematical alphanumeric,
// circled/parenthesised, squared and small-cap letters
// to the ASCII letter they render as. Labels/methods/
// segments only, never hosts.
func foldExtraRune(r rune) rune {
	switch {
	case r >= 0x1d400 && r < 0x1d6a4:
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	case r >= 0x1d7ce && r < 0x1d800:
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	case r >= 0x1f130 && r <= 0x1f149: // squared capitals
		return 'A' + r - 0x1f130
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	}
	if folded, ok := smallCaps[r]; ok {
		return folded
	}
	return r
}

var smallCaps = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\u0262': 'g', '\u029c': 'h', '\u026a': 'i',
	'\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l', '\u1d0d': 'm',
	'\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p', '\u0280': 'r',
	'\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v',
	'\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z', '\u0251': 'a',
	'\u0261': 'g', '\u00b5': 'u', '\u0585': 'o',
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
	'\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0430': 'a',
	'\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
	'\u0445': 'x', '\u0443': 'y', '\u043a': 'k', '\u0456': 'i',
	'\u0455': 's',
}

func foldExtraString(s string) string {
	return strings.Map(foldExtraRune, s)
}

// foldSegmentReview collapses ID-suffix segments
// (usr_41, doc-9, 42.json, -42); ordinary names survive.
func foldSegmentReview(seg string) string {
	if seg == "" || seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	base := seg
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	if isAllDigits(base) {
		return "{id}"
	}
	trimmed := strings.TrimLeft(base, "-_")
	if i := strings.LastIndexAny(trimmed, "-_"); i > 0 &&
		isAllDigits(trimmed[i+1:]) {
		return "{id}"
	}
	return seg
}
