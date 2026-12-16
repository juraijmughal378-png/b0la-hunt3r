package similarity

import (
	"math"
	"strings"
	"testing"
)

// Hardening wave 17 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input shapes.

func TestHardeningNaNThresholdsRejected(t *testing.T) {
	for _, cfg := range []Config{
		{BypassThreshold: math.NaN(), NotBypassedThreshold: 0.5},
		{BypassThreshold: 0.85, NotBypassedThreshold: math.NaN()},
		{BypassThreshold: math.NaN(), NotBypassedThreshold: math.NaN()},
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want NaN rejected", cfg)
		}
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) = nil error, want NaN rejected", cfg)
		}
	}
}

func TestHardeningUnicodeBodiesAreNotIdenticalByDefault(t *testing.T) {
	// Two completely different non-ASCII private bodies must
	// not tokenise to two empty sets and score similarity 1.
	owner := Response{Status: 200, Body: `{"note":"\u79d8\u5bc6\u8ba1\u5212\u7532\u4e59\u4e19\u4e01"}`}
	cross := Response{Status: 200, Body: `{"note":"\u516c\u5f00\u901a\u77e5\u620a\u5df1\u5e9a\u8f9b"}`}
	// JSON keys are shared; the values share no characters.
	r := Flag(owner, cross)
	if r.Verdict == Bypassed {
		t.Fatalf("different unicode bodies flagged Bypassed (sim %.3f)", r.Similarity)
	}
	same := Flag(owner, owner)
	if same.Verdict != Bypassed || same.Similarity != 1 {
		t.Fatalf("identical unicode body = %+v, want Bypassed sim 1", same)
	}
	toks := Tokens("\u79d8\u5bc6 \u8ba1\u5212")
	if len(toks) == 0 {
		t.Fatalf("unicode text produced no tokens")
	}
}

func TestHardeningDenyPatternWhitespaceTrimmed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DenyPatterns = []string{"  access denied\t"}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"id":1,"email":"alice@example.test","balance":10,"name":"alice","city":"muzaffarabad"}`
	r := f.Flag(
		Response{Status: 200, Body: body},
		Response{Status: 200, Body: body + ` Access Denied`})
	if r.Verdict != NotBypassed {
		t.Fatalf("padded deny pattern verdict = %s, want Not bypassed", r.Verdict)
	}
}

func TestHardeningZeroFlaggerDoesNotBypassOnZeroSimilarity(t *testing.T) {
	var f Flagger
	r := f.Flag(
		Response{Status: 200, Body: "alpha bravo charlie delta"},
		Response{Status: 200, Body: "xray yankee zulu quebec"})
	if r.Verdict == Bypassed {
		t.Fatalf("zero Flagger bypassed at sim %.3f", r.Similarity)
	}
}

func TestHardeningLengthRatioCountsRunes(t *testing.T) {
	r := Flag(Response{Status: 200, Body: "\u79d8\u5bc6\u8ba1\u5212"},
		Response{Status: 200, Body: "abcd"})
	if r.LengthRatio != 1 {
		t.Fatalf("LengthRatio = %v, want 1 for equal rune counts", r.LengthRatio)
	}
}

func TestHardeningHugeAndBoundaryShapes(t *testing.T) {
	huge := strings.Repeat("private record alpha bravo ", 60000)
	if r := Flag(Response{200, huge}, Response{200, huge}); r.Verdict != Bypassed {
		t.Fatalf("identical huge bodies = %s", r.Verdict)
	}
	// Exactly at the bypass threshold counts (>=, protocol).
	owner := "a b c d e f g h i j k l m n o p q r s"
	cross := "a b c d e f g h i j k l m n o p q x" // 17/20 = 0.85
	if r := Flag(Response{200, owner}, Response{200, cross}); r.Verdict != Bypassed {
		t.Fatalf("sim %.3f at threshold = %s, want Bypassed", r.Similarity, r.Verdict)
	}
	// Invalid UTF-8 bytes must not panic or tokenise as words.
	r := Flag(Response{200, "\xff\xfe\xfd"}, Response{200, "\x00\x01\x02"})
	_ = r
}
