package referrerleak

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"unicode"
)

// 2026-12-26 review helpers: disguised-letter folding,
// newer secret prefixes and hand-built Detail hygiene,
// at parity with the sibling guard inventories.

// foldExtraLetter folds math-alphanumeric, circled,
// squared, parenthesised, regional-indicator, small-cap,
// modifier and letterlike spellings to the ASCII letter
// or digit they render as. Labels/methods/parameter
// names only — hosts use the IDNA fold, never this.
func foldExtraLetter(r rune) (rune, bool) {
	switch {
	case r >= 0x1d400 && r <= 0x1d6a3:
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off, true
		}
		return 'a' + off - 26, true
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10, true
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
	case r >= 0x2460 && r <= 0x2468:
		return '1' + r - 0x2460, true
	case r >= 0xff10 && r <= 0xff19:
		return '0' + r - 0xff10, true
	}
	if folded, ok := extraLetterFold[r]; ok {
		return folded, true
	}
	return r, false
}

var extraLetterFold = map[rune]rune{
	0x00b5: 'u', 0x0251: 'a', 0x0261: 'g', 0x0262: 'g',
	0x026a: 'i', 0x0274: 'n', 0x0280: 'r', 0x028f: 'y',
	0x0299: 'b', 0x029c: 'h', 0x029f: 'l', 0x02b0: 'h',
	0x02b2: 'j', 0x02b3: 'r', 0x02b7: 'w', 0x02b8: 'y',
	0x02e1: 'l', 0x02e2: 's', 0x02e3: 'x', 0x0585: 'o',
	0x0561: 'a', 0x0578: 'n', 0x057d: 'u',
	0x1d00: 'a', 0x1d04: 'c', 0x1d05: 'd', 0x1d07: 'e',
	0x1d0a: 'j', 0x1d0b: 'k', 0x1d0d: 'm', 0x1d0f: 'o',
	0x1d18: 'p', 0x1d1b: 't', 0x1d1c: 'u', 0x1d20: 'v',
	0x1d21: 'w', 0x1d22: 'z', 0x1d2c: 'A', 0x1d2e: 'B',
	0x1d30: 'D', 0x1d31: 'E', 0x1d33: 'G', 0x1d34: 'H',
	0x1d35: 'I', 0x1d36: 'J', 0x1d37: 'K', 0x1d38: 'L',
	0x1d39: 'M', 0x1d3a: 'N', 0x1d3c: 'O', 0x1d3e: 'P',
	0x1d3f: 'R', 0x1d40: 'T', 0x1d41: 'U', 0x1d42: 'W',
	0x1d43: 'a', 0x1d47: 'b', 0x1d48: 'd', 0x1d49: 'e',
	0x1d4d: 'g', 0x1d4f: 'k', 0x1d50: 'm', 0x1d52: 'o',
	0x1d56: 'p', 0x1d57: 't', 0x1d58: 'u', 0x1d65: 'v',
	0x1d9c: 'c', 0x1da0: 'f', 0x1dbb: 'z',
	0x2071: 'i', 0x207f: 'n', 0x2102: 'C', 0x210a: 'g',
	0x210b: 'H', 0x210c: 'H', 0x210d: 'H', 0x210e: 'h',
	0x2110: 'I', 0x2111: 'I', 0x2112: 'L', 0x2113: 'l',
	0x2115: 'N', 0x2119: 'P', 0x211a: 'Q', 0x211b: 'R',
	0x211c: 'R', 0x211d: 'R', 0x2124: 'Z', 0x2128: 'Z',
	0x212c: 'B', 0x212d: 'C', 0x212e: 'e', 0x212f: 'e',
	0x2130: 'E', 0x2131: 'F', 0x2133: 'M', 0x2134: 'o',
	0x2c7d: 'V', 0xa730: 'f', 0xa731: 's',
}

// foldDisguisedLetters folds extra-letter and fullwidth
// spellings and drops combining marks, so a disguised
// twin aggregates with the plain spelling.
func foldDisguisedLetters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, s)
}

// reviewSecretPrefixes are credential shapes the older
// prefix lists missed (2026-12-26).
var reviewSecretPrefixes = []string{
	"whsec_", "npm_", "hf_", "glpat-", "pypi-", "xoxe-",
	"ghu_", "ghs_", "ghr_", "github_pat_",
}

// reviewSecretShape reports whether s carries a newer
// secret prefix or a credential name glued to a value
// (password=…, token:…, alice:hunter2x).
func reviewSecretShape(s string) bool {
	lowered := strings.ToLower(foldDisguisedLetters(s))
	for _, prefix := range reviewSecretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, sep := range []string{"=", ":"} {
		if name, value, ok := strings.Cut(lowered, sep); ok && value != "" {
			name = strings.TrimSpace(name)
			if i := strings.LastIndexAny(name, " /\\|,;"); i >= 0 {
				name = name[i+1:]
			}
			switch name {
			case "password", "passwd", "pwd", "token", "secret",
				"apikey", "api_key", "auth", "session", "sid",
				"otp", "pin", "credential", "credentials", "bearer":
				return true
			}
			if sep == ":" && len(value) >= 6 && name != "" &&
				!strings.ContainsAny(name, ".") {
				alnum := true
				for _, r := range value {
					if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
						r == '-' || r == '_') {
						alnum = false
					}
				}
				if alnum {
					return true
				}
			}
		}
	}
	return false
}

func reviewShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// dedupeReviewStrings drops empties and duplicates,
// preserving order.
func dedupeReviewStrings(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

// cleanReviewStatuses dedupes, drops implausible
// statuses and sorts, for hand-built Detail entries.
func cleanReviewStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

func clampReviewHits(hits int) int {
	if hits < 0 {
		return 0
	}
	return hits
}

// scrubReviewField redacts a hand-built Detail field
// carrying a secret shape, segment by segment.
func scrubReviewField(s string) string {
	if reviewSecretShape(s) {
		parts := strings.Split(s, "/")
		for i, part := range parts {
			if reviewSecretShape(part) {
				parts[i] = "{redacted}"
			}
		}
		return strings.Join(parts, "/")
	}
	return s
}

// reviewTemplateSegment folds ID-suffix and secret/email
// segments the plain ID shapes miss (usr_41, doc-9,
// 42.json, -42, alice@localhost, whsec_…).
func reviewTemplateSegment(seg string) (string, bool) {
	if strings.Contains(seg, "@") || reviewSecretShape(seg) {
		return "{redacted}", true
	}
	folded := foldDisguisedLetters(seg)
	trimmed := strings.TrimPrefix(folded, "-")
	if trimmed != folded && isAllDigits(trimmed) {
		return "{id}", true
	}
	if i := strings.LastIndexAny(folded, "-_"); i > 0 &&
		isAllDigits(folded[i+1:]) {
		return "{id}", true
	}
	if i := strings.Index(folded, "."); i > 0 && isAllDigits(folded[:i]) {
		return "{id}", true
	}
	return "", false
}
