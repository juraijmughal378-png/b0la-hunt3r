package ratelimit

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: lookalike spellings
// (fullwidth/homoglyph/format-char) must not split one
// identity, method or endpoint below the per-identity
// threshold, secret-shaped labels/methods must never
// print, and the login surface spelled sign-in/log-in
// belongs to loginthrottle like signin/login.

func TestH19IdentityLookalikesAggregate(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	labels := []string{
		"alice", "alice\u00ad", "alice\u2060", "alice\u2066",
		"\uff41lice", "\u0430lice", "alice\ufe0f", "alice\u061c",
	}
	var in []models.Exchange
	for i := 0; i < 20; i++ {
		in = append(in, ex(labels[i%len(labels)], "POST", url, 200, `{}`, captured()))
	}
	out := Analyze(in)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits || !out[0].Loud {
		t.Fatalf("lookalike spellings of one identity must reach the threshold: %+v", out)
	}
	if !reflect.DeepEqual(out[0].Identities, []string{"alice"}) {
		t.Fatalf("identities=%q", out[0].Identities)
	}
	// An invisible-only label is unlabelled, not an identity.
	in = served(20, "POST", url, captured())
	for i := range in {
		in[i].IdentityLabel = "\u2060\u00ad"
	}
	out = Analyze(in)
	if len(out) != 1 || len(out[0].Identities) != 0 {
		t.Fatalf("invisible label must mint no identity: %+v", out)
	}
}

func TestH19IdentitySecretAndEmailNeverPrinted(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	for _, label := range []string{
		"sk-live-FAKESECRET123456",
		"alice:sk-live-FAKESECRET123456",
		"ghp_FAKESECRET1234567890",
		"alice@example.test",
	} {
		in := served(20, "POST", url, captured())
		for i := range in {
			in[i].IdentityLabel = label
		}
		out := Analyze(in)
		if len(out) != 1 || !out[0].Loud {
			t.Fatalf("label %q entries=%+v", label, out)
		}
		if strings.Contains(strings.Join(out[0].Identities, ","), "FAKESECRET") ||
			strings.Contains(out[0].Detail(), "FAKESECRET") ||
			strings.Contains(out[0].Detail(), "alice@example.test") {
			t.Fatalf("label %q leaked: %q / %s", label, out[0].Identities, out[0].Detail())
		}
	}
	// Distinct secret labels stay distinct records.
	in := []models.Exchange{
		ex("sk-live-FAKESECRET111111", "POST", url, 200, `{}`, withHeader("ratelimit-limit")),
		ex("sk-live-FAKESECRET222222", "POST", url, 200, `{}`, withHeader("ratelimit-limit")),
	}
	out := Analyze(in)
	if len(out) != 1 || len(out[0].Identities) != 2 {
		t.Fatalf("distinct secret labels must not merge: %+v", out)
	}
	// A long label is capped in the report.
	in = served(20, "POST", url, captured())
	for i := range in {
		in[i].IdentityLabel = strings.Repeat("a", 500)
	}
	out = Analyze(in)
	if len(out) != 1 || len(out[0].Identities) != 1 || len(out[0].Identities[0]) > 160 {
		t.Fatalf("long label must cap: %+v", out)
	}
}

func TestH19MethodLookalikesAndLeakage(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	methods := []string{"POST", "\uff30OST", "POST\u200b", "POST\u00ad", "P\u2060OST"}
	var in []models.Exchange
	for i := 0; i < 20; i++ {
		in = append(in, ex("alice", methods[i%len(methods)], url, 200, `{}`, captured()))
	}
	out := Analyze(in)
	if len(out) != 1 || out[0].Method != "POST" || out[0].Hits != 20 || !out[0].Loud {
		t.Fatalf("method lookalikes must group: %+v", out)
	}
	for _, method := range []string{
		"Bearer sk-live-FAKESECRET123456",
		"sk-live-FAKESECRET123456",
		strings.Repeat("X", 200),
	} {
		in = served(20, method, url, captured())
		out = Analyze(in)
		if len(out) != 1 {
			t.Fatalf("method %q entries=%+v", method, out)
		}
		if strings.Contains(out[0].Method, "FAKESECRET") ||
			strings.Contains(out[0].Detail(), "FAKESECRET") ||
			len(out[0].Method) > 32 {
			t.Fatalf("method %q leaked: %q / %s", method, out[0].Method, out[0].Detail())
		}
	}
}

func TestH19SensitiveLookalikesAndVocabulary(t *testing.T) {
	loud := []string{
		"https://api.example.test/\uff4ftp/check",  // fullwidth o
		"https://api.example.test/\u043etp/verify", // Cyrillic o
		"https://api.example.test/o\u200btp/verify",
		"https://api.example.test/totp/check",
		"https://api.example.test/mfa/challenge",
		"https://api.example.test/passcode/check",
		"https://api.example.test/verification/start",
	}
	for _, u := range loud {
		if out := Analyze(served(20, "POST", u, captured())); len(out) != 1 || !out[0].Loud {
			t.Fatalf("%s must be sensitive: %+v", u, out)
		}
	}
	// The login surface spelled with a separator is still
	// loginthrottle's, even beside a sensitive token.
	quiet := []string{
		"https://api.example.test/sign-in/otp",
		"https://api.example.test/log-in/reset",
		"https://api.example.test/logon/reset",
		"https://api.example.test/signon/reset",
		"https://api.example.test/research",
		"https://api.example.test/verificationx/start",
	}
	for _, u := range quiet {
		if out := Analyze(served(20, "POST", u, captured())); len(out) != 0 {
			t.Fatalf("%s must stay quiet: %+v", u, out)
		}
	}
}

func TestH19TemplateGroupingAndHygiene(t *testing.T) {
	// Backslash and dot-segment spellings are the same
	// endpoint as the plain spelling.
	for _, alt := range []string{
		"https://api.example.test/api\\otp\\verify",
		"https://api.example.test/api/./otp/verify",
		"https://api.example.test/api/x/../otp/verify",
		"https://api.example.test/\uff4ftp/check",
	} {
		in := append(served(10, "POST", "https://api.example.test/api/otp/verify", captured()),
			served(10, "POST", alt, captured())...)
		// The fullwidth spelling has no /api prefix; pair
		// it with its own plain spelling instead.
		if strings.Contains(alt, "\uff4f") {
			in = append(served(10, "POST", "https://api.example.test/otp/check", captured()),
				served(10, "POST", alt, captured())...)
		}
		out := Analyze(in)
		if len(out) != 1 || out[0].Hits != 20 || !out[0].Loud {
			t.Fatalf("%s must group with the plain spelling: %+v", alt, out)
		}
	}
	// Bidi in a route word neither prints nor splits.
	in := append(served(10, "GET", "https://api.example.test/search/projects", captured()),
		served(10, "GET", "https://api.example.test/search/pro\u202ejects", captured())...)
	out := Analyze(in)
	if len(out) != 1 || out[0].Hits != 20 ||
		strings.Contains(out[0].Template, "\u202e") {
		t.Fatalf("bidi route word: %+v", out)
	}
	// Credential pairs and oversized segments never print.
	for _, u := range []string{
		"https://api.example.test/search/password=hunter2secret",
		"https://api.example.test/search/user:hunter2secret",
		"https://api.example.test/search/" + strings.Repeat("a", 500),
	} {
		out := Analyze(served(20, "GET", u, captured()))
		if len(out) != 1 {
			t.Fatalf("%s entries=%+v", u, out)
		}
		if strings.Contains(out[0].Template, "hunter2secret") ||
			strings.Contains(out[0].Detail(), "hunter2secret") ||
			len(out[0].Template) > 200 {
			t.Fatalf("%s template=%q", u, out[0].Template)
		}
	}
}

func TestH19HeaderAndBodyPhraseVariants(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	for _, name := range []string{
		"retry_after", "Retry\u200b-After", "\uff32etry-After",
		"x_ratelimit_limit", "x-rate-limit\u00ad-remaining",
	} {
		out := Analyze(served(20, "POST", url, withHeader(name)))
		if len(out) != 1 || out[0].Verdict != VerdictHeadersObserved {
			t.Fatalf("header %q must count as guidance: %+v", name, out)
		}
	}
	// Lookalike spellings of the exact refusal phrases
	// are still the phrase (double-space/hyphen near
	// misses stay pinned as non-evidence elsewhere).
	for _, body := range []string{
		"too \u200bmany requests",
		"\uff54oo many requests", // fullwidth t
		"rate \u2060limit exceeded",
		"Rate\u00ad Limit exceeded",
	} {
		in := append(served(20, "POST", url, captured()),
			ex("alice", "POST", url, 403, body, captured()))
		if out := Analyze(in); len(out) != 0 {
			t.Fatalf("body %q must suppress the loud verdict: %+v", body, out)
		}
	}
}

func TestH19DetailHandBuiltScrubbed(t *testing.T) {
	e := Entry{
		Template:   "/search/password=hunter2secret",
		Method:     "Bearer sk-live-FAKESECRET123456",
		Verdict:    VerdictHeadersObserved,
		Identities: []string{"sk-live-FAKESECRET123456", "alice@example.test"},
		Hits:       1, Served: 1, Statuses: []int{200},
	}
	d := e.Detail()
	for _, leak := range []string{"FAKESECRET", "hunter2secret", "alice@example.test"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built Detail leaked %q: %s", leak, d)
		}
	}
	// Ordinary entries render unchanged.
	e = Entry{Template: "/v1/otp/verify", Method: "POST",
		Verdict: VerdictHeadersObserved, Identities: []string{"alice"},
		Hits: 1, Served: 1, Statuses: []int{200}}
	if d := e.Detail(); !strings.HasPrefix(d, "POST /v1/otp/verify:") ||
		!strings.Contains(d, "identities alice") {
		t.Fatalf("ordinary Detail changed: %s", d)
	}
}
