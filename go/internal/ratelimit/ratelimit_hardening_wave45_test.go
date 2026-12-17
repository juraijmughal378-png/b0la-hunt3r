package ratelimit

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 45: identity/method padding, template controls,
// spelling vocabulary, header/body edges, determinism.

func TestWave45IdentityPaddingAggregates(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	labels := []string{"alice", " alice ", "alice\nFAKE", "alice\u200b", "\talice"}
	var in []models.Exchange
	for i := 0; i < 20; i++ {
		in = append(in, ex(labels[i%len(labels)], "POST", url, 200, `{}`, captured()))
	}
	out := Analyze(in)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits || !out[0].Loud {
		t.Fatalf("padded spellings of one identity must reach the per-identity threshold: %+v", out)
	}
	if !reflect.DeepEqual(out[0].Identities, []string{"alice"}) {
		t.Fatalf("identities=%q", out[0].Identities)
	}
	if strings.Contains(out[0].Detail(), "\n") || strings.Contains(out[0].Detail(), "FAKE") {
		t.Fatalf("detail injection: %q", out[0].Detail())
	}
	in = nil
	for i := 0; i < 20; i++ {
		in = append(in, ex("user"+string(rune('a'+i)), "POST", url, 200, `{}`, captured()))
	}
	if out := Analyze(in); len(out) != 0 {
		t.Fatalf("20 distinct identities must stay quiet: %+v", out)
	}
}

func TestWave45MethodPaddingGroups(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	methods := []string{"POST", " post ", "P OST", "post", "POST\u00a0"}
	var in []models.Exchange
	for i := 0; i < 20; i++ {
		in = append(in, ex("alice", methods[i%len(methods)], url, 200, `{}`, captured()))
	}
	out := Analyze(in)
	if len(out) != 1 || out[0].Method != "POST" || out[0].Hits != 20 {
		t.Fatalf("method spellings must group: %+v", out)
	}
}

func TestWave45TemplateControlsAndMatrix(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/search/foo%0aFAKE",
		"https://api.example.test/search;jsessionid=SHORTSECRET",
		"https://api.example.test/otp%0aFAKE/verify",
	} {
		out := Analyze(served(20, "POST", u, captured()))
		if len(out) != 1 {
			t.Fatalf("%s entries=%+v", u, out)
		}
		if strings.ContainsAny(out[0].Template, "\n\r") ||
			strings.Contains(out[0].Template, "SHORTSECRET") ||
			strings.Contains(out[0].Detail(), "SHORTSECRET") {
			t.Fatalf("%s template=%q", u, out[0].Template)
		}
	}
}

func TestWave45SensitiveSpellings(t *testing.T) {
	loud := []string{
		"https://api.example.test/otpVerify",
		"https://api.example.test/OTPVerify",
		"https://api.example.test/send%2Demail",
		"https://api.example.test/api\\otp",
		"https://api.example.test/v2/exports",
	}
	for _, u := range loud {
		if out := Analyze(served(20, "POST", u, captured())); len(out) != 1 || !out[0].Loud {
			t.Fatalf("%s must be sensitive: %+v", u, out)
		}
	}
	quiet := []string{
		"https://api.example.test/research",
		"https://api.example.test/tokenizer",
		"https://api.example.test/chatter",
		"https://api.example.test/items?q=otp",
		"https://api.example.test/login/otp",
		"https://api.example.test/signin-reset",
		"ftp://api.example.test/otp/verify",
	}
	for _, u := range quiet {
		if out := Analyze(served(20, "POST", u, captured())); len(out) != 0 {
			t.Fatalf("%s must stay quiet: %+v", u, out)
		}
	}
}

func TestWave45HeaderBodyDeterminism(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	for _, name := range []string{" Retry-After ", "x-ratelimit-limit", "RateLimit-Policy", "x-rate-limit-remaining"} {
		out := Analyze(served(20, "POST", url, withHeader(name)))
		if len(out) != 1 || out[0].Verdict != VerdictHeadersObserved {
			t.Fatalf("header %q: %+v", name, out)
		}
	}
	for _, name := range []string{"ratelimitx", "x-ratelimitx", "retry-afterx", "retry -after"} {
		out := Analyze(served(20, "POST", url, withHeader(name)))
		if len(out) != 1 || !out[0].Loud {
			t.Fatalf("lookalike header %q must not suppress: %+v", name, out)
		}
	}
	h := append(captured(), models.HeaderRecord{Name: "retry-after", Present: false})
	if out := Analyze(served(20, "POST", url, h)); len(out) != 1 || !out[0].Loud {
		t.Fatalf("absent header must not suppress: %+v", out)
	}
	in := served(20, "POST", url, captured())
	in[0].ResponseBody = strings.Repeat("x", 300*1024)
	if out := Analyze(in); len(out) != 1 || !out[0].Loud {
		t.Fatalf("huge benign body: %+v", out)
	}
	in = append(served(20, "POST", url, captured()),
		ex("bob", "GET", "https://api.example.test/search", 429, "too many", captured()))
	rev := make([]models.Exchange, len(in))
	for i, e := range in {
		rev[len(in)-1-i] = e
	}
	if a, b := Analyze(in), Analyze(rev); !reflect.DeepEqual(a, b) {
		t.Fatalf("order changed output:\n%+v\n%+v", a, b)
	}
	if Analyze(nil) == nil || len(Analyze(nil)) != 0 {
		t.Fatal("nil input must give empty non-nil")
	}
}
