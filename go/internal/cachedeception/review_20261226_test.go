package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold spellings evaded the
// private segment, the static suffix, the private JSON
// field and the method grouping.
func TestReviewMathBoldSpellings(t *testing.T) {
	mathAccount := "\U0001d41a\U0001d41c\U0001d41c\U0001d428\U0001d42e\U0001d427\U0001d42d"
	mathCSS := "\U0001d41c\U0001d42c\U0001d42c"
	for _, rawURL := range []string{
		"https://app.example.test/" + mathAccount + ".css",
		"https://app.example.test/account." + mathCSS,
		"ｈｔｔｐｓ://app.example.test/account.css",  // fullwidth scheme
		"https://app.example.test/account.css.", // trailing dot
		"https://app.example.test/account.css%00",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 200, privateBody),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed || e.Suffix != ".css" {
			t.Fatalf("%s: %+v", rawURL, e)
		}
	}
	// Math-bold / accented private JSON field names.
	for _, body := range []string{
		"{\"\U0001d41e\U0001d426\U0001d41a\U0001d422\U0001d425\":\"a@example.test\"}",
		`{"émail":"a@example.test"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s stayed quiet: %+v", body, e)
		}
	}
	// Math-bold method pools with GET.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
		ex("alice", "\U0001d406\U0001d404\U0001d413",
			"https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Method != "GET" || e.Hits != 2 {
		t.Fatalf("math-bold method split: %+v", e)
	}
}

// Review 2026-12-26: a credential-shaped host label
// printed verbatim in the endpoint (and in hand-built
// Detail), and an over-long segment printed in full.
func TestReviewHostLabelAndLongSegmentLeak(t *testing.T) {
	secret := "ghp_secretvalue123456"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://"+secret+".example.test/account.css", 200, privateBody),
	}))
	if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Detail(), secret) {
		t.Fatalf("host label leaked: %+v / %q", e, e.Detail())
	}
	long := strings.Repeat("a", 300)
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/"+long+"/account.css", 200, privateBody),
	}))
	if strings.Contains(e.Endpoint, strings.Repeat("a", 64)) {
		t.Fatalf("long segment printed: %q", e.Endpoint)
	}
	hand := Entry{Method: secret, Endpoint: "https://" + secret + ".example.test/account",
		Verdict: VerdictStaticSuffixServed, Suffix: ".css",
		Identities: []string{"alice", "alice"}, Hits: -2, Statuses: []int{200}}
	d := hand.Detail()
	if strings.Contains(d, secret) || strings.Contains(d, "-2") ||
		strings.Count(d, "alice") != 1 {
		t.Fatalf("hand-built detail leak/inflation: %q", d)
	}
	// Positive control: genuine endpoint still renders.
	good := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if good.Endpoint != "https://app.example.test/account" {
		t.Fatalf("genuine endpoint broken: %+v", good)
	}
}

// Review 2026-12-26: punycode and unicode spellings of
// one host split into two entries.
func TestReviewPunycodePooling(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--bcher-kva.example.test/account.css", 200, privateBody),
		ex("alice", "GET", "https://bücher.example.test/account.css", 200, privateBody),
	}))
	if e.Hits != 2 {
		t.Fatalf("punycode/unicode split: %+v", e)
	}
}
