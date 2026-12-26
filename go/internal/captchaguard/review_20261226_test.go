package captchaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(url, label, method string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: "<html><form></form></html>"}
}

func TestReviewIdentityMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("https://app.example.test/login", "alice", "GET"),
		reviewEx("https://app.example.test/login", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Method != "GET" {
		t.Fatalf("math twin split: %+v", entries)
	}
}

func TestReviewSecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{
		"whsec_1234567890abcdef", "alice,bob", "password=hunter2secret",
		"npm_1234567890abcdef",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("https://app.example.test/login/usr_41/42.json/doc-9/alice@localhost", label, "GET"),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries = %+v", label, entries)
		}
		e := entries[0]
		joined := strings.Join(e.Identities, " ") + " " + e.Template + " " + e.Detail()
		for _, leak := range []string{label, "usr_41", "42.json", "doc-9", "alice@localhost"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("label %q leaks %q: %s", label, leak, joined)
			}
		}
	}
}

func TestReviewOriginHomographAndPunycode(t *testing.T) {
	// Cyrillic homograph host is a different origin: must not pool.
	entries := Analyze([]models.Exchange{
		reviewEx("https://app.example.test/login", "alice", "GET"),
		reviewEx("https://аpp.example.test/login", "bob", "GET"),
	})
	if len(entries) != 2 {
		t.Fatalf("homograph host pooled: %+v", entries)
	}
	// Punycode and unicode spellings of one host must pool.
	entries = Analyze([]models.Exchange{
		reviewEx("https://xn--mnchen-3ya.example.test/login", "alice", "GET"),
		reviewEx("https://münchen.example.test/login", "bob", "GET"),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 2 {
		t.Fatalf("punycode/unicode split: %+v", entries)
	}
}

func TestReviewMathSensitiveSegment(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("https://app.example.test/𝐥𝐨𝐠𝐢𝐧", "alice", "GET"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha {
		t.Fatalf("math-bold login invisible: %+v", entries)
	}
}

func TestReviewDetailHandBuilt(t *testing.T) {
	e := Entry{Template: "/login/usr_41/whsec_1234567890abcdef", Method: "GET",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Fields:     []string{"g-recaptcha-response", "g-recaptcha-response"}}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-3", "99999",
		"alice, alice", "captcha marker present"} {
		if strings.Contains(d, bad) {
			t.Fatalf("detail contains %q: %s", bad, d)
		}
	}
	good := Entry{Template: "/login", Method: "GET", Verdict: VerdictSensitiveWithCaptcha,
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(good.Detail(), "captcha marker present") {
		t.Fatalf("good detail: %s", good.Detail())
	}
}
