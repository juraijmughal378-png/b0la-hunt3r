package ratelimit

import (
	"strings"
	"testing"
)

// Lane AB 2026-12-23: session-carrier name=value segments
// with short values must not print the value.
func TestAdversarialSessionCarrierPairNotPrinted(t *testing.T) {
	for _, seg := range []string{
		"sessionid=SHORTSECRET", "sid=SHORTSECRET",
		"jsessionid=SHORTSECRET", "PHPSESSID=SHORTSECRET",
		"asp.net_sessionid=SHORTSECRET", "connect.sid=SHORTSECRET",
		"auth_token=SHORTSECRET", "bearer=SHORTSECRET",
		"jwt=SHORTSECRET", "client_secret=SHORTSECRET",
		"sessionid:SHORTSECRET", "jsessionid:SHORTSECRET",
	} {
		out := Analyze(served(20, "POST",
			"https://api.example.test/search/"+seg, captured()))
		if len(out) != 1 {
			t.Fatalf("%s entries=%+v", seg, out)
		}
		if strings.Contains(out[0].Template, "SHORTSECRET") ||
			strings.Contains(out[0].Detail(), "SHORTSECRET") {
			t.Fatalf("%s leaked: template=%q detail=%q", seg, out[0].Template, out[0].Detail())
		}
	}
	// Hand-built entry scrubbed at render too.
	e := Entry{Template: "/search/jsessionid=SHORTSECRET", Method: "POST",
		Verdict: VerdictHeadersObserved, Hits: 1, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "SHORTSECRET") {
		t.Fatalf("hand-built detail leaked: %q", e.Detail())
	}
}
