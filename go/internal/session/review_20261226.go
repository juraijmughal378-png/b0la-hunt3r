package session

import "strings"

// foldExtraLetter folds mathematical/circled/squared/
// small-cap/modifier letter spellings to the ASCII letter
// they imitate and drops combining marks, so a disguised
// spelling aggregates with the plain one (review
// 2026-12-26; sibling guard-lane fold set).
func foldExtraLetter(r rune) rune {
	switch {
	case r >= 0x0300 && r <= 0x036f:
		return -1
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	case r >= 0x1f130 && r <= 0x1f149:
		return 'A' + r - 0x1f130
	case r >= 0x1f170 && r <= 0x1f189:
		return 'A' + r - 0x1f170
	case r >= 0x1f1e6 && r <= 0x1f1ff:
		return 'A' + r - 0x1f1e6
	}
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'},
		{0x1d44e, 'a'}, {0x1d468, 'A'}, {0x1d482, 'a'},
		{0x1d49c, 'A'}, {0x1d4b6, 'a'}, {0x1d4d0, 'A'},
		{0x1d4ea, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'},
		{0x1d586, 'a'}, {0x1d5a0, 'A'}, {0x1d5ba, 'a'},
		{0x1d5d4, 'A'}, {0x1d5ee, 'a'}, {0x1d608, 'A'},
		{0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + r - block.start
		}
	}
	if folded, ok := smallCapLetters[r]; ok {
		return folded
	}
	return r
}

var smallCapLetters = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't',
	'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e',
	'ᶠ': 'f', 'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j',
	'ᵏ': 'k', 'ˡ': 'l', 'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o',
	'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u',
	'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y', 'ᶻ': 'z',
}

// secretDisplayPrefixes are credential shapes that must
// never print as a label, field name or path component
// (review 2026-12-26; whsec_/npm_/hf_ family added).
var secretDisplayPrefixes = []string{
	"sk-", "sk_", "ghp_", "gho_", "ghu_", "github_pat_",
	"glpat-", "xoxb-", "xoxp-", "xoxe-", "akia", "aiza",
	"whsec_", "npm_", "hf_", "rk_live_", "sk_live",
	"pypi-", "dop_v1_",
}

func hasSecretDisplayShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretDisplayPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

// displaySafe renders caller/config text for display:
// sanitised, and wholly redacted when secret-shaped.
func displaySafe(s string) string {
	if hasSecretDisplayShape(s) {
		return "{redacted}"
	}
	return sanitizeForError(s)
}

// displayConfigPath renders a config path without leaking
// a credential-shaped component or injecting log lines.
func displayConfigPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if hasSecretDisplayShape(part) {
			parts[i] = "{redacted}"
		}
	}
	return sanitizeForError(strings.Join(parts, "/"))
}
