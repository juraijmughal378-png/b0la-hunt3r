package clientreport

import (
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Lane H 2026-12-25: disguised identifier spellings.
//
// proofcontract.NormalizeRuleName folds case, padding and
// ASCII separators (hyphen/dot/space/tab) only, so a
// hand-edited pack or matrix row spelling a known
// non-confirming rule with a non-breaking/em space,
// fullwidth letters, a slash/colon separator, a variation
// selector, a combining mark or a homoglyph
// ("graphql\u00a0binding\u00a0mismatch",
// "ｇｒａｐｈｑｌ＿ｂｉｎｄｉｎｇ＿ｍｉｓｍａｔｃｈ",
// "graphql/binding/mismatch") read as that rule to a human
// but bound nothing in the machine checks: Build counted
// the pack as a confirmed finding and the matrix row as
// reportable, exactly the relabel lane AY closed for the
// plain spelling. The same disguise on a downgrade class
// ("cache\u00a0leak") made a cache-leak row reportable.
//
// foldIdent is the detection view of an identifier (rule,
// class): fullwidth/circled/math letters fold to ASCII,
// homoglyphs and accented letters to their base letter,
// invisible format characters and combining marks are
// removed, and every remaining non-alphanumeric run
// (any Unicode space, slash, colon, unicode hyphen, ...)
// collapses to one underscore. A free-text rule still
// cannot fold into a known name unless it reads as one:
// extra words stay extra words.
func foldIdent(s string) string { return foldIdentMode(s, false) }

// foldIdentMode folds an identifier; invisible characters
// are removed (joined spelling) or, with
// invisibleAsSeparator, read as the separator they may be
// disguising ("graphql<ZWSP>binding_mismatch"). Known-rule
// checks try both: either reading is the disguise.
func foldIdentMode(s string, invisibleAsSeparator bool) string {
	var b strings.Builder
	lastUnderscore := true // also trims leading separators
	for _, r := range s {
		r = foldIdentRune(r)
		switch {
		case r < 0 && !invisibleAsSeparator:
			// Invisible: removed, not a separator.
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastUnderscore = false
		default:
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	return strings.TrimRight(b.String(), "_")
}

func foldIdentRune(r rune) rune {
	switch {
	case r >= '！' && r <= '～': // fullwidth ASCII
		r = r - '！' + '!'
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		r = 'A' + (r - 0x24b6)
	case r >= 0x24d0 && r <= 0x24e9: // circled small
		r = 'a' + (r - 0x24d0)
	case r >= 0x1d400 && r <= 0x1d6a5: // mathematical alphanumeric
		r = foldMathRune(r)
	case r == 0x00ad || r == 0x034f || r == 0x061c ||
		r == 0x180e || (r >= 0x180b && r <= 0x180f) ||
		r == 0x17b4 || r == 0x17b5 ||
		(r >= 0x200b && r <= 0x200f) ||
		(r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2060 && r <= 0x206f) ||
		r == 0x115f || r == 0x1160 || r == 0x3164 ||
		(r >= 0xfe00 && r <= 0xfe0f) || r == 0xfeff ||
		r == 0xffa0 || r == 0xfffc ||
		(r >= 0xe0000 && r <= 0xe01ef):
		return -1 // invisible format character
	case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
		return -1 // combining mark spliced into a letter
	}
	if folded, ok := identHomoglyphs[r]; ok {
		r = folded
	}
	return unicode.ToLower(r)
}

func foldMathRune(r rune) rune {
	blocks := []struct{ start, length rune }{
		{0x1d400, 52}, {0x1d434, 52}, {0x1d468, 52},
		{0x1d49c, 52}, {0x1d4d0, 52}, {0x1d504, 52},
		{0x1d538, 52}, {0x1d56c, 52}, {0x1d5a0, 52},
		{0x1d5d4, 52}, {0x1d608, 52}, {0x1d63c, 52},
		{0x1d670, 52},
	}
	for _, block := range blocks {
		if r >= block.start && r < block.start+block.length {
			off := r - block.start
			if off < 26 {
				return 'A' + off
			}
			return 'a' + (off - 26)
		}
	}
	for _, start := range []rune{0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6} {
		if r >= start && r < start+10 {
			return '0' + (r - start)
		}
	}
	return r
}

// identHomoglyphs maps Cyrillic/Greek lookalikes and
// accented Latin-1 letters to the ASCII letter a reader
// sees (same table reportlint's scan uses).
var identHomoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'ω': 'w', 'η': 'n', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
	'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a',
	'å': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ò': 'o',
	'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ù': 'u',
	'ú': 'u', 'û': 'u', 'ü': 'u', 'ý': 'y', 'ÿ': 'y',
	'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A',
	'Å': 'A', 'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E',
	'Ì': 'I', 'Í': 'I', 'Î': 'I', 'Ï': 'I', 'Ò': 'O',
	'Ó': 'O', 'Ô': 'O', 'Õ': 'O', 'Ö': 'O', 'Ù': 'U',
	'Ú': 'U', 'Û': 'U', 'Ü': 'U', 'Ý': 'Y', 'Ñ': 'N',
	'Ç': 'C',
}

// disguisedNonConfirmingRule reports whether rule reads as
// a known non-confirming oracle rule under foldIdent,
// however it was spelled.
func disguisedNonConfirmingRule(rule string) bool {
	return proofcontract.IsNonConfirmingRule(foldIdent(rule)) ||
		proofcontract.IsNonConfirmingRule(foldIdentMode(rule, true))
}

// disguisedConfirmingRule is the mirror: a confirming rule
// beside a non-confirmed verdict buries a finding.
func disguisedConfirmingRule(rule string) bool {
	return proofcontract.IsConfirmingRule(foldIdent(rule)) ||
		proofcontract.IsConfirmingRule(foldIdentMode(rule, true))
}

// disguisedNonReportableClass reports whether class reads
// as a downgrade class (cache leak / field-stripped read)
// the oracle never reports, however spelled.
func disguisedNonReportableClass(class string) bool {
	switch foldIdent(class) {
	case "cache_leak", "field_stripped_read":
		return true
	}
	return false
}

// matrixEffectiveReportable / matrixEffectiveCandidate are
// the only routes this package counts or renders a matrix
// row as reportable/candidate: matrixreport's effective
// flags plus the disguised-spelling demotions above, which
// matrixreport's ASCII-only normalisation cannot see.
func matrixEffectiveReportable(row matrixreport.Row) bool {
	return matrixreport.EffectiveReportable(row) &&
		!disguisedNonConfirmingRule(row.Rule) &&
		!disguisedNonReportableClass(row.Class)
}

func matrixEffectiveCandidate(row matrixreport.Row) bool {
	return matrixreport.EffectiveCandidate(row) &&
		!disguisedNonConfirmingRule(row.Rule) &&
		!disguisedNonReportableClass(row.Class)
}

// renderable returns the Report as the renderers may
// present it. Build already guarantees Findings are
// confirmed, contract-valid and deduplicated, but a
// hand-built Report bypasses Build: before lane H a
// refused pack, a confirmed pack beside a non-confirming
// rule, or the same pack listed twice in Findings
// rendered and counted as confirmed findings (severity
// table included), while the taxonomy section alone
// re-checked. Now every renderer starts here: only a
// pack whose verdict is confirmed and whose rule does not
// read as non-confirming stays a finding, exact duplicates
// count once (added to Duplicates), and demoted packs move
// to Triage (Excluded) where they are listed as not
// counted. The receiver is not mutated.
func (r Report) renderable() Report {
	if len(r.Findings) == 0 {
		return r
	}
	out := r
	out.Findings = nil
	out.Excluded = append([]proofcontract.Pack(nil), r.Excluded...)
	out.ExcludedIntegrity = append([]PackIntegrity(nil), r.ExcludedIntegrity...)
	// Valid findings first, so a relabelled copy of the
	// same proof cannot bury the real one by arriving
	// first; demoted copies of a kept finding are
	// duplicates, not triage.
	seen := map[string]bool{}
	for _, pass := range []bool{true, false} {
		for _, f := range r.Findings {
			// Review 2026-12-26: the full confirmation
			// bar (second clean run, distinct identities,
			// no downgrade class, trusted manifest), not
			// verdict+rule alone.
			valid := findingRenderable(f)
			if valid != pass {
				continue
			}
			key := duplicateKey(f.Pack)
			if seen[key] {
				out.Duplicates++
				continue
			}
			seen[key] = true
			if valid {
				f.Class = canonicalFindingClass(f)
				out.Findings = append(out.Findings, f)
				continue
			}
			out.demoted = append(out.demoted, f)
			out.Excluded = append(out.Excluded, f.Pack)
			out.ExcludedIntegrity = append(out.ExcludedIntegrity, f.Integrity)
		}
	}
	return out
}

// demotedConfirmedNote explains a Triage pack that claims
// a confirmed verdict but does not meet the confirmation
// bar, so the triage line never reads as a finding that
// was merely misplaced. Empty for ordinary non-confirmed
// packs. Review 2026-12-26: the reason is the full bar
// (demotionReason), not the rule alone.
func demotedConfirmedNote(p proofcontract.Pack, integrity PackIntegrity) string {
	return demotionReason(Finding{Pack: p, Integrity: integrity})
}
