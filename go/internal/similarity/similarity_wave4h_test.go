package similarity

import (
	"math"
	"strings"
	"sync"
	"testing"
)

// Hardening extra wave4 H (2026-12-20): precedence between
// the frozen rules, exact threshold edges on the
// not-bypassed side, tokeniser separators, config extremes
// and concurrent use of one Flagger. Thresholds and deny
// patterns stay protocol-frozen; these pin behaviour
// around them.

const wave4hBody = "alpha bravo charlie delta echo foxtrot golf hotel india juliet " +
	"kilo lima mike november oscar papa quebec romeo sierra tango"

// The enforcement detector outranks similarity: a cross
// body that is the owner's body plus a deny word is
// "Not bypassed" even at similarity > 0.95, and a refusal
// status outranks the detector (the reason names the
// status, not the pattern).
func TestWave4HDenyAndRefusalPrecedence(t *testing.T) {
	owner := Response{200, wave4hBody}
	r := Flag(owner, Response{200, wave4hBody + " login"})
	if r.Similarity < 0.95 {
		t.Fatalf("fixture similarity = %.3f, want > 0.95", r.Similarity)
	}
	if r.Verdict != NotBypassed || !strings.Contains(r.Reason, "enforcement-detector") {
		t.Fatalf("deny over similarity = %+v, want Not bypassed via detector", r)
	}
	// Substring rule is frozen: "login" inside a longer
	// word still matches the detector.
	r = Flag(owner, Response{200, wave4hBody + " loginsmith"})
	if r.Verdict != NotBypassed || !strings.Contains(r.Reason, "enforcement-detector") {
		t.Fatalf("deny substring in word = %+v, want Not bypassed via detector", r)
	}
	for _, status := range []int{401, 403, 404} {
		r = Flag(owner, Response{status, wave4hBody + " login"})
		if r.Verdict != NotBypassed || !strings.Contains(r.Reason, "refusal status") {
			t.Fatalf("cross %d = %+v, want refusal-status reason", status, r)
		}
	}
}

// Exact not-bypassed edge: similarity == threshold is not
// "< threshold", so it lands in "Is enforced??"; just
// below it is "Not bypassed". A custom bypass threshold of
// 1.0 admits only identical token sets.
func TestWave4HThresholdEdges(t *testing.T) {
	// inter 2, union 4 => sim exactly 0.50.
	r := Flag(Response{200, "a b c"}, Response{200, "a b d"})
	if r.Similarity != 0.5 || r.Verdict != EnforcedUnknown {
		t.Fatalf("sim at not-bypassed threshold = %+v, want 0.5 / Is enforced??", r)
	}
	// inter 3, union 7 => sim ~0.429 < 0.50.
	r = Flag(Response{200, "a b c d e"}, Response{200, "a b c f g"})
	if r.Verdict != NotBypassed {
		t.Fatalf("sim %.3f below threshold = %s, want Not bypassed", r.Similarity, r.Verdict)
	}
	cfg := DefaultConfig()
	cfg.BypassThreshold = 1
	cfg.NotBypassedThreshold = math.Nextafter(1, 0) // valid: strictly below
	f, err := New(cfg)
	if err != nil {
		t.Fatalf("extreme-but-valid thresholds rejected: %v", err)
	}
	if r := f.Flag(Response{200, wave4hBody}, Response{200, wave4hBody}); r.Verdict != Bypassed {
		t.Fatalf("identical at threshold 1.0 = %+v, want Bypassed!", r)
	}
	r = f.Flag(Response{200, wave4hBody}, Response{200, wave4hBody + " uniform"})
	if r.Verdict == Bypassed {
		t.Fatalf("near-identical bypassed at threshold 1.0: %+v", r)
	}
	for _, bad := range []Config{
		{BypassThreshold: math.Nextafter(1, 2), NotBypassedThreshold: 0.5},
		{BypassThreshold: 0.85, NotBypassedThreshold: -math.SmallestNonzeroFloat64},
		{BypassThreshold: math.SmallestNonzeroFloat64, NotBypassedThreshold: 0},
	} {
		if _, err := New(bad); err == nil {
			t.Errorf("New(%+v) accepted, want rejected", bad)
		}
	}
}

// Deny patterns match literally after trimming the ends:
// internal whitespace is significant, unicode case folds,
// and an empty pattern list disables the detector.
func TestWave4HDenyPatternShapes(t *testing.T) {
	owner := Response{200, wave4hBody}
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"access  denied"} // double space
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.Flag(owner, Response{200, wave4hBody + " access denied"}); r.Verdict != Bypassed {
		t.Fatalf("double-space pattern matched single-space body: %+v", r)
	}
	if r := f.Flag(owner, Response{200, wave4hBody + " access  denied"}); r.Verdict != NotBypassed {
		t.Fatalf("double-space pattern missed double-space body: %+v", r)
	}

	cfg.DenyPatterns = []string{"CAFÉ"}
	f, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.Flag(owner, Response{200, wave4hBody + " café"}); r.Verdict != NotBypassed {
		t.Fatalf("unicode deny pattern case-fold missed: %+v", r)
	}

	cfg.DenyPatterns = nil
	f, err = New(cfg)
	if err != nil {
		t.Fatalf("nil deny patterns rejected: %v", err)
	}
	if got := f.Config().DenyPatterns; len(got) != 0 {
		t.Fatalf("Config().DenyPatterns = %v, want empty", got)
	}
	if r := f.Flag(owner, Response{200, wave4hBody + " login"}); r.Verdict != Bypassed {
		t.Fatalf("no patterns but detector fired: %+v", r)
	}
	// Duplicates are preserved (trimmed), not deduplicated.
	cfg.DenyPatterns = []string{" login ", "login"}
	f, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Config().DenyPatterns; len(got) != 2 || got[0] != "login" || got[1] != "login" {
		t.Fatalf("Config().DenyPatterns = %v, want [login login]", got)
	}
	// Mutating a DefaultConfig result must not retune the
	// next caller's default.
	d := DefaultConfig()
	d.DenyPatterns[0] = "alpha"
	d.BypassThreshold = 0.01
	if fresh := DefaultConfig(); fresh.DenyPatterns[0] == "alpha" || fresh.BypassThreshold != 0.85 {
		t.Fatalf("DefaultConfig shares state across calls: %+v", fresh)
	}
}

// Tokeniser separators and Jaccard algebra: punctuation
// splits, fullwidth forms are distinct tokens (no NFKC
// folding), invalid UTF-8 separates instead of panicking,
// and Jaccard is symmetric and bounded on every shape —
// including the empty-string key Tokens never produces.
func TestWave4HTokensAndJaccardAlgebra(t *testing.T) {
	toks := Tokens("a_b c-d e.f 3.14 don't")
	for _, want := range []string{"a", "b", "c", "d", "e", "f", "3", "14", "don", "t"} {
		if !toks[want] {
			t.Errorf("Tokens missing %q in %v", want, toks)
		}
	}
	if got := Tokens("ab\xffcd"); len(got) != 2 || !got["ab"] || !got["cd"] {
		t.Errorf("invalid UTF-8 tokens = %v, want {ab cd}", got)
	}
	if got := Tokens("\xff\xfe\x80"); len(got) != 0 {
		t.Errorf("invalid-only tokens = %v, want empty", got)
	}
	full := Tokens("ＡＢＣ１２３")
	if len(full) != 1 || full["abc123"] {
		t.Errorf("fullwidth tokens = %v, want one non-ASCII token", full)
	}
	if got := Jaccard(full, Tokens("abc123")); got != 0 {
		t.Errorf("fullwidth vs ascii Jaccard = %v, want 0 (no NFKC)", got)
	}
	sets := []map[string]bool{
		nil, {}, {"": true}, {"a": true}, {"a": true, "b": false},
		{"a": true, "b": true}, {"b": true, "c": true},
	}
	for _, a := range sets {
		for _, b := range sets {
			ab, ba := Jaccard(a, b), Jaccard(b, a)
			if ab != ba || ab < 0 || ab > 1 || math.IsNaN(ab) {
				t.Errorf("Jaccard(%v,%v)=%v Jaccard(%v,%v)=%v, want symmetric in [0,1]",
					a, b, ab, b, a, ba)
			}
		}
	}
}

// Known baseline shape, pinned: two punctuation-only 2xx
// bodies tokenise to two empty sets and score identical —
// exactly the false-flag shape the benchmark measures, so
// it must not change silently. Empty vs non-empty is the
// opposite extreme.
func TestWave4HEmptyAndPunctuationBodies(t *testing.T) {
	for _, pair := range [][2]string{{"{}", "[]"}, {"!!!", "???"}, {"", ""}} {
		r := Flag(Response{200, pair[0]}, Response{200, pair[1]})
		if r.Similarity != 1 || r.Verdict != Bypassed {
			t.Errorf("Flag(%q,%q) = %+v, want sim 1 Bypassed!", pair[0], pair[1], r)
		}
	}
	r := Flag(Response{200, ""}, Response{200, "alpha"})
	if r.Similarity != 0 || r.LengthRatio != 0 || r.Verdict != NotBypassed {
		t.Fatalf("empty vs non-empty = %+v, want sim 0 ratio 0 Not bypassed", r)
	}
}

// Sweep: every status/body combination yields a verdict in
// the frozen set, measurements in [0,1], a non-empty
// reason, the input statuses echoed, and Flagged agreeing
// with the verdict. Similarity is symmetric under swap.
func TestWave4HFlagSweepInvariants(t *testing.T) {
	statuses := []int{-1, 0, 199, 200, 299, 300, 403, 500}
	bodies := []string{"", wave4hBody, wave4hBody + " login", "xray yankee zulu"}
	for _, os_ := range statuses {
		for _, cs := range statuses {
			for _, ob := range bodies {
				for _, cb := range bodies {
					r := Flag(Response{os_, ob}, Response{cs, cb})
					switch r.Verdict {
					case Bypassed, NotBypassed, EnforcedUnknown:
					default:
						t.Fatalf("verdict %q outside frozen set (%+v)", r.Verdict, r)
					}
					if r.Similarity < 0 || r.Similarity > 1 || math.IsNaN(r.Similarity) ||
						r.LengthRatio < 0 || r.LengthRatio > 1 || math.IsNaN(r.LengthRatio) {
						t.Fatalf("measurements out of range: %+v", r)
					}
					if r.Reason == "" || r.OwnerStatus != os_ || r.CrossStatus != cs {
						t.Fatalf("result incomplete: %+v", r)
					}
					if r.Flagged() != (r.Verdict != NotBypassed) {
						t.Fatalf("Flagged disagrees with verdict: %+v", r)
					}
					if swapped := Flag(Response{cs, cb}, Response{os_, ob}); swapped.Similarity != r.Similarity {
						t.Fatalf("similarity asymmetric: %+v vs %+v", r, swapped)
					}
				}
			}
		}
	}
}

// One Flagger judged concurrently (the benchmark replays in
// parallel) must give the single-threaded answer every
// time; run under -race this also proves Flag/Config share
// no mutable state.
func TestWave4HConcurrentFlagger(t *testing.T) {
	f, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	owner := Response{200, wave4hBody}
	cross := Response{200, wave4hBody + " uniform"}
	want := f.Flag(owner, cross)
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if got := f.Flag(owner, cross); got != want {
					errs <- "concurrent Flag differs"
					return
				}
				cfg := f.Config()
				cfg.DenyPatterns[0] = "mutated"
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	if f.Config().DenyPatterns[0] == "mutated" {
		t.Fatal("concurrent Config() mutation reached the flagger")
	}
}
