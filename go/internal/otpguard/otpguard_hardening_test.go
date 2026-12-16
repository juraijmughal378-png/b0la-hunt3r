package otpguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.

// Specifically-named code parameters in the spellings APIs
// actually use (camelCase and compound names) are code
// parameters anywhere, not only on an OTP endpoint; generic
// lookalikes stay quiet.
func TestHardeningSpecificParamSpellings(t *testing.T) {
	for _, param := range []string{
		"verificationCode", "one_time_code", "otp_code",
		"verification-code", "totp_code",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "https://app.example.test/callback?" + param + "=123456"},
		})
		if _, ok := verdicts(entries)[VerdictCodeInURL]; !ok {
			t.Errorf("param %s entries = %+v, want code-in-url", param, entries)
		}
	}
	for _, param := range []string{"code", "pin", "codes", "otpcodex"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "https://app.example.test/callback?" + param + "=123456"},
		})
		if _, ok := verdicts(entries)[VerdictCodeInURL]; ok {
			t.Errorf("param %s entries = %+v, want no code-in-url", param, entries)
		}
	}
	// A code in the fragment is never sent to the server.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/callback#otp=123456"},
	})
	if len(entries) != 0 {
		t.Fatalf("fragment code entries = %+v, want none", entries)
	}
}

// A 429 on the template is throttling evidence even when the
// throttled request itself carries no recorded code (the
// limiter answered before the body was recorded): it must
// suppress the attempt-volume verdict for that method, and
// only that method.
func TestHardeningThrottledSuppressesVolume(t *testing.T) {
	mk := func(n int, extra ...models.Exchange) []models.Exchange {
		exs := []models.Exchange{}
		for i := 0; i < n; i++ {
			exs = append(exs, models.Exchange{
				IdentityLabel: "alice", Method: "POST", Status: 401,
				URL:         "https://app.example.test/auth/otp",
				RequestBody: fmt.Sprintf("code=%06d", i),
			})
		}
		return append(exs, extra...)
	}
	if _, ok := verdicts(Analyze(mk(9)))[VerdictAttemptVolume]; ok {
		t.Fatal("9 submissions must not flag attempt volume")
	}
	if _, ok := verdicts(Analyze(mk(10)))[VerdictAttemptVolume]; !ok {
		t.Fatal("10 submissions must flag attempt volume")
	}
	throttled := models.Exchange{
		IdentityLabel: "alice", Method: "POST", Status: 429,
		URL: "https://app.example.test/auth/otp",
	}
	entries := Analyze(mk(10, throttled))
	if _, ok := verdicts(entries)[VerdictAttemptVolume]; ok {
		t.Fatalf("429 without code must suppress volume: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictThrottled]; !ok {
		t.Fatalf("throttled verdict missing: %+v", entries)
	}
	otherMethod := throttled
	otherMethod.Method = "GET"
	entries = Analyze(mk(10, otherMethod))
	if _, ok := verdicts(entries)[VerdictAttemptVolume]; !ok {
		t.Fatalf("GET 429 must not suppress POST volume: %+v", entries)
	}
}

// Extraction shapes: a JSON float is not a 4-digit code, a
// JSON unicode-escaped key is the same parameter, a
// malformed form sibling or semicolon separator must not
// hide the code, and non-ASCII decimal digits count by
// digits, not bytes.
func TestHardeningCodeExtraction(t *testing.T) {
	post := func(body string) []Entry {
		return Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://app.example.test/auth/otp",
				RequestBody: body},
		})
	}
	if entries := post(`{"code":1234.5}`); len(entries) != 0 {
		t.Errorf("JSON float code entries = %+v, want none", entries)
	}
	for _, body := range []string{
		`{"cod\u0065":"1234"}`,
		"bad=%zz&code=1234",
		"user=alice;code=1234",
		"code=١٢٣٤", // Arabic-Indic digits, 4 of them
	} {
		entries := post(body)
		e, ok := verdicts(entries)[VerdictShortCodeAccepted]
		if !ok {
			t.Errorf("body %q entries = %+v, want short-code", body, entries)
			continue
		}
		if !strings.Contains(strings.Join(e.Params, ","), "len4") {
			t.Errorf("body %q params = %v, want len4 shape", body, e.Params)
		}
	}
}

// Boundaries and huge inputs: 5 digits is neither verdict
// (documented gap), a huge JSON code reports its true
// length shape, and code values never reach the detail.
func TestHardeningBoundariesAndHuge(t *testing.T) {
	post := func(body string) []Entry {
		return Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL:         "https://app.example.test/auth/otp",
				RequestBody: body},
		})
	}
	if entries := post("code=12345"); len(entries) != 0 {
		t.Fatalf("5-digit code entries = %+v, want none", entries)
	}
	huge := strings.Repeat("7", 5000)
	entries := post(`{"otp":"` + huge + `"}`)
	e, ok := verdicts(entries)[VerdictCodeAccepted]
	if !ok || len(e.Params) != 1 || e.Params[0] != "otp:len5000" {
		t.Fatalf("huge JSON code entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), huge[:64]) {
		t.Fatalf("detail leaks code value")
	}
}
