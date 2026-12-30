package proofcontract

// Lane BA wave7 2026-12-30: identity-folding residuals
// past lane I. Decomposed spellings already folded (the
// combining marks drop), but the precomposed forms of
// Vietnamese stacked diacritics, dot-below letters and
// Romanian comma-below letters did not, so "nguyễn" and
// "nguyen" — one identity to every reader, exactly as
// "josé"/"jose" already fold — passed as distinct.
// Hangul syllables vs their jamo spelling (conjoining
// and compatibility), superscript digits/letters, and
// circled/parenthesised numbers >= 10 (the 1-9 forms
// folded, the two-digit forms did not) had the same gap.

import "testing"

func TestLaneBAWave7IdentityFoldingResiduals(t *testing.T) {
	for name, pair := range map[string][2]string{
		// Vietnamese stacked diacritics (precomposed).
		"vietnamese nguyen":     {"nguyễn", "nguyen"},
		"vietnamese upper":      {"NGUYỄN", "nguyen"},
		"vietnamese dang":       {"đặng", "dang"},
		"vietnamese tran":       {"trần", "tran"},
		"vietnamese phuong":     {"phượng", "phuong"},
		"vietnamese viet":       {"việt", "viet"},
		"vietnamese decomposed": {"nguye\u0302\u0303n", "nguyễn"},
		// Dot-below (and dot-above/line-below kin).
		"dot below krsna":      {"kṛṣṇa", "krsna"},
		"dot below ahmad":      {"aḥmad", "ahmad"},
		"dot below rama":       {"ṛāma", "rama"},
		"dot below ml":         {"ṃḷṭḍ", "mltd"},
		"dot below decomposed": {"m\u0323", "ṃ"},
		// Romanian comma below, vs plain and vs the
		// older cedilla spelling.
		"romanian s":         {"ș", "s"},
		"romanian t":         {"ț", "t"},
		"romanian upper":     {"ȘȚ", "st"},
		"romanian bucuresti": {"București", "bucuresti"},
		"romanian cedilla":   {"şa", "șa"},
		// Hangul: syllable vs conjoining jamo, and vs
		// compatibility jamo.
		"hangul ga conjoining":  {"가", "\u1100\u1161"},
		"hangul han conjoining": {"한", "\u1112\u1161\u11ab"},
		"hangul hanguk conjoining": {"한국",
			"\u1112\u1161\u11ab\u1100\u116e\u11a8"},
		"hangul ga compat":     {"가", "ㄱㅏ"},
		"hangul han compat":    {"한", "ㅎㅏㄴ"},
		"hangul hanguk compat": {"한국", "ㅎㅏㄴㄱㅜㄱ"},
		// Superscript digits and letters.
		"superscript one":    {"user¹", "user1"},
		"superscript zero":   {"user⁰", "user0"},
		"superscript digits": {"x²y³⁴⁵⁶⁷⁸⁹", "x2y3456789"},
		"superscript alice":  {"ᵃˡⁱᶜᵉ", "alice"},
		"superscript caps":   {"ᴬᴸᴵᶜᴱ", "alice"},
		"modifier letters":   {"ʰʲʳʷʸ", "hjrwy"},
		// Circled / parenthesised / full-stop numbers
		// >= 10.
		"circled ten":        {"user⑩", "user10"},
		"circled twenty":     {"user⑳", "user20"},
		"circled twenty-one": {"user㉑", "user21"},
		"circled fifty":      {"user㊿", "user50"},
		"parenthesised ten":  {"user⑽", "user10"},
		"full-stop ten":      {"user⒑", "user10"},
	} {
		if FoldIdentityLabel(pair[0]) != FoldIdentityLabel(pair[1]) {
			t.Errorf("%s: %q and %q fold apart (%q vs %q)",
				name, pair[0], pair[1],
				FoldIdentityLabel(pair[0]), FoldIdentityLabel(pair[1]))
		}
	}
	// A self-replay under a superscript spelling of the
	// owner label is not a distinct identity.
	pack := laneMPack()
	pack.Identities.AccessedAs = "ᵃˡⁱᶜᵉ"
	pack.Exchanges[1].Identity = "ᵃˡⁱᶜᵉ"
	pack.Exchanges[2].Identity = "ᵃˡⁱᶜᵉ"
	if res := Validate(pack); res.Valid {
		t.Errorf("superscript self-replay validated as distinct identities")
	}
	// Positive controls: genuinely distinct identities
	// still fold apart, in every family above.
	for _, pair := range [][2]string{
		{"alice", "bob"},
		{"nguyen1", "nguyen2"},
		{"ș", "ț"},
		{"한", "항"},
		{"가", "나"},
		{"user²", "user³"},
		{"user⑩", "user⑪"},
		{"user10", "user11"},
		{"krsna", "krsnb"},
	} {
		if FoldIdentityLabel(pair[0]) == FoldIdentityLabel(pair[1]) {
			t.Errorf("%q and %q must not fold together (%q)",
				pair[0], pair[1], FoldIdentityLabel(pair[0]))
		}
	}
	if res := Validate(laneMPack()); !res.Valid {
		t.Errorf("baseline pack rejected: %v", res.Problems)
	}
}
