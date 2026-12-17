package otpguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 47 (2026-12-17): OTP endpoint spellings
// servers actually route — extension, matrix parameter,
// compound and camelCase segments. Lookalikes stay inert.
func TestWave47EndpointSpellings(t *testing.T) {
	post := func(path string) []Entry {
		return Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://app.example.test" + path, RequestBody: "code=1234"},
		})
	}
	for _, path := range []string{
		"/auth/otp.json", "/auth/otp;jsessionid=abc",
		"/auth/one-time-code", "/auth/verification-code",
		"/auth/verifyOtp", "/auth/2fa-verify", "/auth/totp/setup",
	} {
		if _, ok := verdicts(post(path))[VerdictShortCodeAccepted]; !ok {
			t.Errorf("path %s: want short-code loud", path)
		}
	}
	for _, path := range []string{"/auth/otp2", "/auth/hotp", "/auth/code"} {
		if entries := post(path); len(entries) != 0 {
			t.Errorf("lookalike %s: entries=%+v, want none", path, entries)
		}
	}
}

// Bracket parameter spellings and grouped code values
// (spaces/hyphens as users type them) are the same code.
func TestWave47ParamSpellingsAndGroupedCodes(t *testing.T) {
	for name, ex := range map[string]models.Exchange{
		"query bracket": {IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/callback?otp[]=123456"},
		"body bracket": {IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/otp", RequestBody: "otp[code]=1234"},
		"json bracket": {IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/otp", RequestBody: `{"otp[]":"1234"}`},
	} {
		entries := Analyze([]models.Exchange{ex})
		found := false
		for _, e := range entries {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: entries=%+v, want a loud verdict", name, entries)
		}
	}
	for _, body := range []string{"code=123+456"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://app.example.test/auth/otp", RequestBody: body},
		})
		e, ok := verdicts(entries)[VerdictCodeAccepted]
		if !ok || len(e.Params) != 1 || e.Params[0] != "code:len6" {
			t.Errorf("grouped code %q: entries=%+v, want code:len6 accepted", body, entries)
		}
	}
}

// Identity/method padding aggregates, empty identity is
// not listed, templates carry no controls and
// percent-encoded hosts still parse.
func TestWave47PaddingTemplateAndPercentHost(t *testing.T) {
	mk := func(label, method, raw string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			URL: raw, Status: 200, RequestBody: "code=1234"}
	}
	entries := Analyze([]models.Exchange{
		mk("alice\nFAKE", " post ", "https://app.example.test/auth/otp"),
		mk("alice\u200b", "POST", "https://app.example.test/auth/otp"),
		mk("", "P\u00a0OST", "https://%61pp.example.test/auth/otp"),
		mk("alice", "POST", "https://app.example.test/auth/otp%0a"),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "\n") ||
			strings.ContainsAny(e.Template, "\n\r") ||
			strings.ContainsAny(e.Method, " \u00a0") {
			t.Fatalf("injection survived: %+v detail=%q", e, e.Detail())
		}
		for _, id := range e.Identities {
			if id == "" || strings.Contains(id, "FAKE") {
				t.Fatalf("identity not normalised: %+v", e)
			}
		}
	}
	loud := verdicts(entries)[VerdictShortCodeAccepted]
	if loud.Hits < 3 || !reflect.DeepEqual(loud.Identities, []string{"alice"}) {
		t.Fatalf("padding split aggregation: %+v", entries)
	}
}

// Attempt volume is per host: five submissions each to
// two hosts is not ten to one endpoint.
func TestWave47VolumePerHostAndThrottledSpecific(t *testing.T) {
	var exchanges []models.Exchange
	for _, host := range []string{"a.example.test", "b.example.test"} {
		for i := 0; i < 5; i++ {
			exchanges = append(exchanges, models.Exchange{
				IdentityLabel: "alice", Method: "POST", Status: 401,
				URL:         "https://" + host + "/auth/otp",
				RequestBody: fmt.Sprintf("code=%06d", i),
			})
		}
	}
	if _, ok := verdicts(Analyze(exchanges))[VerdictAttemptVolume]; ok {
		t.Fatalf("cross-host submissions merged into volume: %+v", Analyze(exchanges))
	}
	// A 429 off-endpoint earns no throttled verdict
	// (existing pin), but still suppresses attempt
	// volume for its template.
	var volume []models.Exchange
	for i := 0; i < 10; i++ {
		volume = append(volume, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 401,
			URL:         "https://app.example.test/callback",
			RequestBody: fmt.Sprintf("otp=%06d", i),
		})
	}
	volume = append(volume, models.Exchange{
		IdentityLabel: "alice", Method: "POST", Status: 429,
		URL: "https://app.example.test/callback", RequestBody: "otp=123456",
	})
	entries := Analyze(volume)
	if _, ok := verdicts(entries)[VerdictAttemptVolume]; ok {
		t.Fatalf("specific-param 429 did not suppress volume: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictThrottled]; ok {
		t.Fatalf("off-endpoint 429 earned throttled verdict: %+v", entries)
	}
}

// A short code carried in the path of an OTP endpoint is
// the same exposure as one in the query. Huge/malformed
// inputs stay bounded, values never leak, reordering is
// deterministic.
func TestWave47CodeInPathHugeDeterminism(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/auth/otp/1234"},
	})
	found := false
	for _, e := range entries {
		if e.Loud && !strings.Contains(e.Template, "1234") &&
			!strings.Contains(e.Detail(), "1234") {
			found = true
		}
	}
	if !found {
		t.Fatalf("path code entries=%+v, want loud without the value", entries)
	}
	input := []models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: `{"otp":"` + strings.Repeat("7", 300000) + `"}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: `{"otp":`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/callback?otp=" + strings.Repeat("9", 100000)},
	}
	first := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reordering changed result:\n%+v\n%+v", got, first)
	}
	for _, e := range first {
		if strings.Contains(e.Detail(), strings.Repeat("7", 32)) ||
			strings.Contains(e.Detail(), strings.Repeat("9", 32)) {
			t.Fatalf("code value leaked: %q", e.Detail())
		}
	}
}
