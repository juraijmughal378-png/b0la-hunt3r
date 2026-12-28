package similarity

import "testing"

// Review 2026-12-28: a deny pattern that is not valid
// UTF-8 was accepted, then strings.ToLower in denyMatch
// silently rewrote each invalid byte to U+FFFD — so the
// pattern "\xff" became a replacement-character pattern
// matching any body containing U+FFFD (or any invalid
// byte), retuning the frozen detector to a pattern the
// operator never wrote. Validate must reject it, like
// the empty/invisible-only patterns it already rejects.
func TestReview20261228InvalidUTF8DenyPatternRejected(t *testing.T) {
	for _, bad := range []string{"\xff", "log\xffin", "\x80", "access \xc3\x28denied"} {
		cfg := DefaultConfig()
		cfg.DenyPatterns = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate accepted invalid UTF-8 deny pattern %q", bad)
		}
		if _, err := New(cfg); err == nil {
			t.Errorf("New accepted invalid UTF-8 deny pattern %q", bad)
		}
	}
	// Positive controls: valid non-ASCII patterns, and an
	// explicit U+FFFD pattern (valid UTF-8, written on
	// purpose), still validate and match as written.
	for _, ok := range []string{"café", "login", "\uFFFD"} {
		cfg := DefaultConfig()
		cfg.DenyPatterns = []string{ok}
		if _, err := New(cfg); err != nil {
			t.Errorf("New rejected valid deny pattern %q: %v", ok, err)
		}
	}
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"café"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner := Response{Status: 200, Body: "alpha bravo charlie delta echo foxtrot"}
	if r := f.Flag(owner, Response{Status: 200, Body: owner.Body + " café"}); r.Verdict != NotBypassed {
		t.Errorf("valid unicode deny pattern stopped matching: %+v", r)
	}
	if r := Flag(owner, owner); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
}

// Review 2026-12-28 (second pass): Greek final sigma is a
// pure case variant — uppercase Σ word-finally is written
// ς in lowercase, but strings.ToLower maps Σ to σ, so the
// same word in upper vs lower case compared unequal.
// Tokens documents "case carries no weight" and deny
// patterns are "case-insensitive substrings", yet an
// all-uppercase Greek owner body scored similarity 0
// against its own lowercase form (missed "Bypassed!"),
// and a lowercase Greek deny pattern ending in ς missed
// the uppercase enforcement page. strings.EqualFold
// treats ς/σ/Σ as one letter; ToLower alone does not.
func TestReview20261228GreekFinalSigmaCaseFolding(t *testing.T) {
	// Same Greek words, owner uppercase, cross lowercase
	// (word-final sigma written ς): case-only difference.
	owner := Response{Status: 200, Body: "ΟΔΟΣ ΚΟΣΜΟΣ ΛΟΓΟΣ ΧΡΟΝΟΣ ΤΟΠΟΣ"}
	cross := Response{Status: 200, Body: "οδος κοσμος λογος χρονος τοπος"}
	if r := Flag(owner, cross); r.Verdict != Bypassed || r.Similarity != 1 {
		t.Errorf("case-only Greek difference = %+v, want Bypassed! sim 1", r)
	}
	if got := Tokens("ΟΔΟΣ"); !got["οδος"] && !got["οδοσ"] {
		t.Errorf("Tokens(ΟΔΟΣ) = %v, want the folded token", got)
	}
	if Jaccard(Tokens("ΟΔΟΣ ΛΟΓΟΣ"), Tokens("οδος λογος")) != 1 {
		t.Errorf("upper/lower Greek token sets differ: %v vs %v",
			Tokens("ΟΔΟΣ ΛΟΓΟΣ"), Tokens("οδος λογος"))
	}
	// Deny side: lowercase pattern ending in final sigma
	// must match the uppercase enforcement body.
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"εισοδος"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plain := Response{Status: 200, Body: "alpha bravo charlie delta echo foxtrot"}
	if r := f.Flag(plain, Response{Status: 200, Body: plain.Body + " ΕΙΣΟΔΟΣ"}); r.Verdict != NotBypassed {
		t.Errorf("uppercase Greek deny word missed: %+v, want Not bypassed", r)
	}
	// Positive controls: genuinely different Greek words
	// still score low, accented/Cyrillic lookalikes still
	// do not match the frozen deny patterns, and plain
	// identical ASCII still bypasses.
	if r := Flag(owner, Response{Status: 200, Body: "αλφα βήτα γάμμα δέλτα έψιλον"}); r.Verdict == Bypassed {
		t.Errorf("different Greek bodies bypassed: %+v", r)
	}
	if r := Flag(plain, Response{Status: 200, Body: plain.Body + " l\u043egin"}); r.Verdict != Bypassed {
		t.Errorf("Cyrillic lookalike started matching deny patterns: %+v", r)
	}
	if r := Flag(plain, plain); r.Verdict != Bypassed {
		t.Errorf("positive control broken: %+v", r)
	}
}
