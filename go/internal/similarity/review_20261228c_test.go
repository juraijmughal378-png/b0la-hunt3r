package similarity

import (
	"strings"
	"testing"
)

// Review 2026-12-28c (wave AO, third pass): foldInvisible
// missed the Hangul filler characters U+115F, U+1160,
// U+3164 and U+FFA0 — default-ignorable blanks, but
// category Lo, so neither the Cf rule nor the variation
// selector ranges caught them. An enforcement
// page reading "log<blank>in" therefore evaded the deny
// detector and could score "Bypassed!" on similarity
// alone, exactly the evasion foldInvisible exists to
// neutralise. A deny pattern made only of such a blank
// likewise folded to itself instead of the empty pattern
// Validate rejects.
func TestReview20261228cBlankFillersFoldInDenyMatch(t *testing.T) {
	owner := Response{Status: 200, Body: wave25Body}
	for _, ins := range []string{
		"\u115f", // Hangul choseong filler
		"\u1160", // Hangul jungseong filler
		"\u3164", // Hangul filler
		"\uffa0", // halfwidth Hangul filler
	} {
		r := Flag(owner, Response{Status: 200, Body: wave25Body + " log" + ins + "in"})
		if r.Verdict != NotBypassed || !strings.Contains(r.Reason, "enforcement-detector") {
			t.Errorf("login split by blank %q = %+v, want Not bypassed via detector", ins, r)
		}
		// A pattern of only that blank folds to the empty
		// pattern, which matches every body: reject it.
		cfg := DefaultConfig()
		cfg.DenyPatterns = []string{ins}
		if _, err := New(cfg); err == nil {
			t.Errorf("New accepted blank-only deny pattern %q", ins)
		}
	}
	// Pattern side folds the same way: a blank-split
	// pattern still matches the plain enforcement word.
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"log\u3164in"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.Flag(owner, Response{Status: 200, Body: wave25Body + " login"}); r.Verdict != NotBypassed {
		t.Errorf("blank-split pattern missed plain login: %+v", r)
	}
	// Positive controls: visible differences stay literal
	// (space-split and accented lookalikes are not the deny
	// word), and identical plain bodies still bypass.
	for _, cross := range []string{
		wave25Body + " log in",
		wave25Body + " logi\u0301n",
	} {
		if r := Flag(owner, Response{Status: 200, Body: cross}); r.Verdict != Bypassed {
			t.Errorf("visible lookalike %q = %+v, want Bypassed! (no detector match)", cross, r)
		}
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
}

// Review 2026-12-28c (third pass, second bug): foldCase
// handled Greek final sigma but not the other full case
// foldings strings.ToLower leaves split: ß folds to "ss"
// (its uppercase spelling is SS, so "STRASSE" lowercases
// to "strasse" while "straße" stays "straße"), the Latin
// ligatures ﬀ/ﬁ/ﬂ/ﬃ/ﬄ fold to their letter sequences, and
// long s ſ folds to s. Tokens documents "case carries no
// weight" and deny patterns are "case-insensitive
// substrings", yet the same word in those spellings
// compared unequal — a missed "Bypassed!" on similarity
// and an enforcement word spelled with a ligature evading
// the detector.
func TestReview20261228cFullCaseFoldingSharpSAndLigatures(t *testing.T) {
	owner := Response{Status: 200, Body: "STRASSE OFFICE PROFILE SETTINGS ACCOUNT"}
	cross := Response{Status: 200, Body: "straße oﬃce proﬁle settings account"}
	if r := Flag(owner, cross); r.Verdict != Bypassed || r.Similarity != 1 {
		t.Errorf("case-fold spelling difference = %+v, want Bypassed! sim 1", r)
	}
	if Jaccard(Tokens("STRASSE"), Tokens("straße")) != 1 {
		t.Errorf("sharp-s token sets differ: %v vs %v",
			Tokens("STRASSE"), Tokens("straße"))
	}
	// Deny side: a plain pattern matches the ligature /
	// sharp-s spelling, and a sharp-s pattern matches the
	// SS spelling.
	plain := Response{Status: 200, Body: "alpha bravo charlie delta echo foxtrot"}
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"office", "straße"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{plain.Body + " oﬃce", plain.Body + " STRASSE"} {
		if r := f.Flag(plain, Response{Status: 200, Body: body}); r.Verdict != NotBypassed {
			t.Errorf("folded deny word in %q missed: %+v, want Not bypassed", body, r)
		}
	}
	// Positive controls: a genuinely different spelling
	// (single s) is not the deny word, accented/Cyrillic
	// lookalikes still do not match, and identical plain
	// bodies still bypass.
	if r := f.Flag(plain, Response{Status: 200, Body: plain.Body + " strase"}); r.Verdict != Bypassed {
		t.Errorf("single-s lookalike matched sharp-s pattern: %+v", r)
	}
	if r := Flag(plain, Response{Status: 200, Body: plain.Body + " l\u043egin"}); r.Verdict != Bypassed {
		t.Errorf("Cyrillic lookalike started matching deny patterns: %+v", r)
	}
	if r := Flag(plain, plain); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
}
