package otpguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestCodeInURLLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/auth/otp/verify?otp=123456"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/callback?code=oauthsample"},
	})
	by := verdicts(entries)
	e, ok := by[VerdictCodeInURL]
	if !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "123456") {
		t.Fatalf("detail leaks code value: %s", e.Detail())
	}
	if len(e.Params) != 1 || e.Params[0] != "otp:len6" {
		t.Fatalf("params = %v", e.Params)
	}
}

func TestShortCodeAcceptedLoudFormAndJSON(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/2fa", RequestBody: "code=1234"},
		{IdentityLabel: "bob", Method: "POST", Status: 201,
			URL: "https://app.example.test/auth/mfa", RequestBody: `{"pin":"987"}`},
		{IdentityLabel: "bob", Method: "POST", Status: 401,
			URL: "https://app.example.test/auth/mfa", RequestBody: "code=1234"},
	})
	hits := 0
	for _, e := range entries {
		if e.Verdict != VerdictShortCodeAccepted || !e.Loud {
			t.Fatalf("entries = %+v", entries)
		}
		hits += e.Hits
		if strings.Contains(e.Detail(), "1234") || strings.Contains(e.Detail(), "987") {
			t.Fatalf("detail leaks code value: %s", e.Detail())
		}
	}
	if hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCodeAcceptedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/totp", RequestBody: `{"totp":123456}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/totp", RequestBody: "verification_code=12345"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCodeAccepted || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAttemptVolumeLoudAndThrottledSuppresses(t *testing.T) {
	mk := func(n int, lastStatus int) []models.Exchange {
		out := []models.Exchange{}
		for i := 0; i < n; i++ {
			status := 401
			if i == n-1 {
				status = lastStatus
			}
			out = append(out, models.Exchange{
				IdentityLabel: "alice", Method: "POST", Status: status,
				URL:         "https://app.example.test/auth/otp/verify",
				RequestBody: fmt.Sprintf("otp=%06d", i),
			})
		}
		return out
	}
	by := verdicts(Analyze(mk(12, 401)))
	e, ok := by[VerdictAttemptVolume]
	if !ok || !e.Loud || e.Hits != 12 {
		t.Fatalf("volume entries = %+v", by)
	}
	by = verdicts(Analyze(mk(12, 429)))
	if _, ok := by[VerdictAttemptVolume]; ok {
		t.Fatalf("throttled volume still loud: %+v", by)
	}
	if e, ok := by[VerdictThrottled]; !ok || e.Loud || e.Hits != 1 {
		t.Fatalf("throttled entries = %+v", by)
	}
	if by = verdicts(Analyze(mk(9, 401))); len(by) != 0 {
		t.Fatalf("below threshold flagged: %+v", by)
	}
}

func TestThrottledQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 429,
			URL: "https://app.example.test/auth/verify-code", RequestBody: "code=123456"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictThrottled || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/one-time", RequestBody: "otp=1234"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/one-time", RequestBody: "otp=5678"},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictCodeInURL, VerdictShortCodeAccepted, VerdictAttemptVolume,
		VerdictCodeAccepted, VerdictThrottled,
	} {
		e := Entry{Template: "/auth/otp", Method: "POST", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Params: []string{"otp:len6"}}
		if d := e.Detail(); !strings.Contains(d, "/auth/otp") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/otp"); got != "/users/{id}/otp" {
		t.Fatalf("templateOf = %q", got)
	}
}
