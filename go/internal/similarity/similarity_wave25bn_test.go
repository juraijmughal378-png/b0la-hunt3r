package similarity

import (
	"math"
	"strings"
	"testing"
)

// Wave 25 BN hardening: the enforcement detector matched
// deny patterns as raw substrings, so an enforcement page
// reading "log<ZWSP>in" — visually "login" — evaded it
// and could score "Bypassed!" on similarity alone.
// Invisible format characters are now folded on both
// sides of the match; visible differences (whitespace,
// accents) stay literal, and thresholds plus the frozen
// pattern list are untouched.

const wave25Body = "alpha bravo charlie delta echo foxtrot golf hotel india juliet " +
	"kilo lima mike november oscar papa quebec romeo sierra tango"

func TestWave25BNInvisibleSplitDenyWordsStillMatch(t *testing.T) {
	owner := Response{200, wave25Body}
	for _, ins := range []string{
		"\u200b", "\u200c", "\u200d", "\u2060", "\u00ad",
		"\ufeff", "\ufe0f", "\u034f", "\u202e", "\U000e006c",
		"\u17b4", "\u180b",
	} {
		r := Flag(owner, Response{200, wave25Body + " log" + ins + "in"})
		if r.Verdict != NotBypassed || !strings.Contains(r.Reason, "enforcement-detector") {
			t.Errorf("login split by %q = %+v, want Not bypassed via detector", ins, r)
		}
	}
	// Multi-word and other frozen patterns fold the same way.
	for _, cross := range []string{
		wave25Body + " access\u200b denied",
		wave25Body + " forb\ufe0fidden",
		wave25Body + " ple\u200base sign in",
	} {
		if r := Flag(owner, Response{200, cross}); r.Verdict != NotBypassed {
			t.Errorf("invisible-split deny phrase %q = %+v, want Not bypassed", cross, r)
		}
	}
	// Symmetry: an invisible-split deny word in the
	// owner's body counts as the owner matching too, so
	// the both-bodies fall-through still applies.
	r := Flag(Response{200, wave25Body + " log\u200bin"},
		Response{200, wave25Body + " login"})
	if r.Verdict != Bypassed {
		t.Fatalf("owner invisible login + cross plain login = %+v, want Bypassed! fall-through", r)
	}
}

// Visible differences are not folded: an accented or
// space-split lookalike is not the deny word, and the
// body-side whitespace rule stays literal (complementing
// wave4H's pattern-side pin).
func TestWave25BNVisibleLookalikesDoNotMatch(t *testing.T) {
	owner := Response{200, wave25Body}
	for _, cross := range []string{
		wave25Body + " logi\u0301n", // combining accent
		wave25Body + " log in",
		wave25Body + " access  denied", // double space, single-space pattern
	} {
		if r := Flag(owner, Response{200, cross}); r.Verdict != Bypassed {
			t.Errorf("visible lookalike %q = %+v, want Bypassed! (no detector match)", cross, r)
		}
	}
}

// The pattern side folds too, and a pattern that is only
// invisible characters is rejected: it would fold to the
// empty pattern Validate already forbids because it
// matches every body.
func TestWave25BNPatternSideFoldingAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"log\u200bin"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.Flag(Response{200, wave25Body}, Response{200, wave25Body + " login"}); r.Verdict != NotBypassed {
		t.Fatalf("invisible-split pattern missed plain login: %+v", r)
	}
	for _, bad := range []string{"\u200b", " \ufeff ", "\U000e0041", "\u034f\ufe0f", "\u2060"} {
		cfg.DenyPatterns = []string{bad}
		if _, err := New(cfg); err == nil {
			t.Errorf("New with format-only pattern %q accepted, want rejected", bad)
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate with format-only pattern %q accepted, want rejected", bad)
		}
	}
	for _, ok := range []string{"a\u200b", "!!!", " log\ufe0fin "} {
		cfg.DenyPatterns = []string{ok}
		if _, err := New(cfg); err != nil {
			t.Errorf("New with pattern %q rejected: %v", ok, err)
		}
	}
}

// Infinite thresholds are out of (0, 1] in either slot,
// like NaN (pinned earlier) — a +Inf bypass threshold
// must not silently mean "never bypass".
func TestWave25BNInfiniteThresholdsRejected(t *testing.T) {
	for _, bad := range []Config{
		{BypassThreshold: math.Inf(1), NotBypassedThreshold: 0.5},
		{BypassThreshold: 0.85, NotBypassedThreshold: math.Inf(1)},
		{BypassThreshold: math.Inf(-1), NotBypassedThreshold: 0.5},
		{BypassThreshold: 0.85, NotBypassedThreshold: math.Inf(-1)},
	} {
		if _, err := New(bad); err == nil {
			t.Errorf("New(%+v) accepted, want rejected", bad)
		}
	}
}

func TestWave25BNFoldInvisible(t *testing.T) {
	if got := foldInvisible("a\u200bb\ufe0fc\U000e0041d e\u0301"); got != "abcd e\u0301" {
		t.Errorf("foldInvisible = %q, want %q", got, "abcd e\u0301")
	}
	if got := foldInvisible(""); got != "" {
		t.Errorf("foldInvisible(empty) = %q", got)
	}
	plain := "access denied — café"
	if got := foldInvisible(plain); got != plain {
		t.Errorf("foldInvisible(plain) = %q, want unchanged", got)
	}
	once := foldInvisible("x\u2060y\u034fz")
	if twice := foldInvisible(once); twice != once {
		t.Errorf("foldInvisible not idempotent: %q -> %q", once, twice)
	}
}
