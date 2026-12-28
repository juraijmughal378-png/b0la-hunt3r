package ratelimit

import "testing"

// 2026-12-28 wave I: 2FA / password-change surfaces are
// guessable sensitive endpoints like otp/mfa/reset, and a
// JSON-unicode-escaped refusal phrase is still throttle
// evidence.
func TestReview20261228TwoFactorAndPasswordSensitive(t *testing.T) {
	for _, path := range []string{
		"/auth/2fa", "/auth/2fa/confirm",
		"/account/change-password", "/account/password",
	} {
		out := Analyze(served(20, "POST",
			"https://api.example.test"+path, captured()))
		if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
			t.Fatalf("path %s must be sensitive: %+v", path, out)
		}
	}
	// Positive controls: login surface still excluded,
	// ordinary path still quiet.
	if out := Analyze(served(25, "POST",
		"https://api.example.test/login/password", captured())); len(out) != 0 {
		t.Fatalf("login exclusion broke: %+v", out)
	}
	if out := Analyze(served(25, "POST",
		"https://api.example.test/v1/users", captured())); len(out) != 0 {
		t.Fatalf("ordinary path flagged: %+v", out)
	}
}

func TestReview20261228EscapedBodyPhraseEvidence(t *testing.T) {
	url := "https://api.example.test/v1/invite"
	for _, body := range []string{
		`{"error":"too\u0020many requests"}`,
		`{"error":"rate\u0020limit exceeded"}`,
	} {
		xs := append(served(20, "POST", url, captured()),
			ex("alice", "POST", url, 403, body, captured()))
		if out := Analyze(xs); len(out) != 0 {
			t.Fatalf("body %q must suppress loud: %+v", body, out)
		}
	}
	// Positive control: no phrase still loud.
	xs := append(served(20, "POST", url, captured()),
		ex("alice", "POST", url, 403, `{"error":"denied"}`, captured()))
	if out := Analyze(xs); len(out) != 1 ||
		out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("plain refusal must stay loud: %+v", out)
	}
}
