package similarity

import (
	"math"
	"strings"
	"testing"
)

// Hardening wave 28 (2026-12-17). Thresholds and deny
// patterns are protocol-frozen; these tests pin behaviour
// around them, not new values.

// Jaccard takes token sets: a false entry is an absent
// token, not a member. Counting map length instead made
// {a:false} vs {a:false} score 0 instead of identical-empty.
func TestWave28JaccardFalseEntriesAreAbsent(t *testing.T) {
	if got := Jaccard(map[string]bool{"a": false}, map[string]bool{"a": false}); got != 1 {
		t.Errorf("false-only sets Jaccard = %v, want 1", got)
	}
	if got := Jaccard(map[string]bool{"a": true, "b": false},
		map[string]bool{"a": true}); got != 1 {
		t.Errorf("false entry counted in union: %v, want 1", got)
	}
	if got := Jaccard(map[string]bool{"a": false}, map[string]bool{"a": true}); got != 0 {
		t.Errorf("absent vs present Jaccard = %v, want 0", got)
	}
	if got := Jaccard(nil, nil); got != 1 {
		t.Errorf("nil sets Jaccard = %v, want 1", got)
	}
}

// Combining marks are part of the word they modify: bodies
// differing only by a combining accent (or an Indic vowel
// sign) must not tokenise identically.
func TestWave28CombiningMarksStayInTokens(t *testing.T) {
	plain := Tokens("cafe resume")
	accented := Tokens("cafe\u0301 resume\u0301")
	if len(plain) != 2 || len(accented) != 2 {
		t.Fatalf("tokens = %v / %v", plain, accented)
	}
	if Jaccard(plain, accented) != 0 {
		t.Fatalf("accent-only difference scored identical: %v vs %v", plain, accented)
	}
	// A leading mark with no base letter starts no token.
	if got := Tokens("\u0301 \u0301"); len(got) != 0 {
		t.Fatalf("orphan marks tokenised: %v", got)
	}
	// Identical accented bodies still match exactly.
	body := "cafe\u0301 private record alpha bravo charlie"
	if r := Flag(Response{200, body}, Response{200, body}); r.Verdict != Bypassed {
		t.Fatalf("identical accented body = %+v", r)
	}
}

// Deny matching is the frozen case-insensitive substring
// rule: real case variants match, unicode lookalikes and
// hyphenated spellings do not, and no body text (secret or
// otherwise) reaches the Reason.
func TestWave28DenyLookalikesAndNoBodyLeak(t *testing.T) {
	owner := Response{200, "alpha bravo charlie delta echo foxtrot golf hotel"}
	for _, crossBody := range []string{
		"LOGIN required FAKESECRET28",
		"Please Sign In FAKESECRET28",
		"ACCESS DENIED FAKESECRET28",
	} {
		r := Flag(owner, Response{200, crossBody})
		if r.Verdict != NotBypassed {
			t.Errorf("cross %q verdict = %s, want Not bypassed", crossBody, r.Verdict)
		}
		if strings.Contains(r.Reason, "FAKESECRET28") {
			t.Errorf("reason leaks body text: %q", r.Reason)
		}
	}
	// Cyrillic о in "lоgin" is not the frozen pattern; the
	// verdict then falls to similarity (disjoint => low).
	r := Flag(owner, Response{200, "l\u043egin required alpha bravo charlie delta echo foxtrot golf hotel"})
	if strings.Contains(r.Reason, "enforcement-detector") {
		t.Errorf("lookalike matched deny patterns: %+v", r)
	}
}

// Status-class edges around the frozen bypass rule: an
// identical body is not "Bypassed!" when the owner's status
// is not 2xx-class or the cross status leaves 2xx.
func TestWave28StatusClassBoundaries(t *testing.T) {
	body := "alpha bravo charlie delta echo foxtrot"
	for _, pair := range [][2]int{
		{0, 200}, {99, 200}, {300, 200}, {200, 199}, {200, 300},
		{200, 301}, {-200, 200}, {200, -200},
	} {
		r := Flag(Response{pair[0], body}, Response{pair[1], body})
		if r.Verdict == Bypassed {
			t.Errorf("owner %d cross %d identical body bypassed", pair[0], pair[1])
		}
		if r.Similarity != 1 {
			t.Errorf("owner %d cross %d similarity = %v, want 1", pair[0], pair[1], r.Similarity)
		}
	}
	if r := Flag(Response{201, body}, Response{204, body}); r.Verdict != Bypassed {
		t.Errorf("2xx-to-2xx identical = %s, want Bypassed!", r.Verdict)
	}
	for _, status := range []int{401, 403, 404} {
		if r := Flag(Response{200, body}, Response{status, body}); r.Verdict != NotBypassed {
			t.Errorf("cross %d identical body = %s, want Not bypassed", status, r.Verdict)
		}
	}
}

// Config validation and freezing: infinities rejected, the
// flagger is immune to later caller mutation of the pattern
// slice, and Flagged covers exactly the two triage verdicts.
func TestWave28ConfigFreezingAndFlagged(t *testing.T) {
	for _, cfg := range []Config{
		{BypassThreshold: math.Inf(1), NotBypassedThreshold: 0.5},
		{BypassThreshold: 0.85, NotBypassedThreshold: math.Inf(-1)},
		{BypassThreshold: 0.85, NotBypassedThreshold: 0.85},
		{BypassThreshold: 1, NotBypassedThreshold: 0.5, DenyPatterns: []string{"  "}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) accepted", cfg)
		}
	}
	cfg := DefaultConfig()
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DenyPatterns[0] = "alpha"
	cfg.BypassThreshold = 0.01
	owner := Response{200, "alpha bravo charlie delta"}
	if r := f.Flag(owner, owner); r.Verdict != Bypassed {
		t.Fatalf("caller mutation retuned flagger: %+v", r)
	}
	got := f.Config()
	got.DenyPatterns[0] = "alpha"
	if f.Config().DenyPatterns[0] == "alpha" {
		t.Fatal("Config() shares the pattern slice")
	}
	for verdict, want := range map[Verdict]bool{
		Bypassed: true, EnforcedUnknown: true, NotBypassed: false, "": false, "bogus": false,
	} {
		if r := (Result{Verdict: verdict}); r.Flagged() != want {
			t.Errorf("Flagged(%q) = %v, want %v", verdict, r.Flagged(), want)
		}
	}
	// Determinism over repeated judging, huge body included.
	huge := strings.Repeat("private alpha bravo ", 30000)
	first := Flag(Response{200, huge}, Response{200, huge + "charlie"})
	for i := 0; i < 10; i++ {
		if r := Flag(Response{200, huge}, Response{200, huge + "charlie"}); r != first {
			t.Fatal("repeated Flag differs")
		}
	}
}
