package csrfguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave7 (2026-12-20): CDN/proxy-added x-* headers are not a
// CSRF defence, ASP.NET anti-forgery header spellings are a
// token defence, more dangerous verbs defeat the low-risk
// telemetry reading, and a quoted SameSite value still parses.
func TestWave7InfraCDNHeadersNotDefence(t *testing.T) {
	for _, name := range []string{
		"x-amz-cf-id", "x-amz-request-id", "x-azure-clientip",
		"x-azure-ref", "x-fd-healthprobe", "x-goog-request-id",
		"x-ms-request-id",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		hardeningOnly(t, entries, VerdictNoDefence)
	}
}

func TestWave7AntiForgeryTokenSpellings(t *testing.T) {
	for _, name := range []string{
		"x-request-verification-token", "__RequestVerificationToken",
		"x-anti-forgery-token",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		e := hardeningOnly(t, entries, VerdictDefence)
		if len(e.Defences) != 1 || e.Defences[0] != DefenceTokenHeader {
			t.Fatalf("%s defences=%v", name, e.Defences)
		}
	}
}

func TestWave7DangerousVerbsDefeatLowRisk(t *testing.T) {
	for _, path := range []string{
		"/analytics/remove-user", "/telemetry/createAccount",
		"/beacon/grantrole", "/metrics/checkout",
		"/ping/reset", "/tracking/invite-user",
		"/analytics/upload", "/telemetry/revoke-token",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200)})
		hardeningOnly(t, entries, VerdictNoDefence)
	}
	// Genuine beacon stays quiet.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/analytics/events", 200)})
	hardeningOnly(t, entries, VerdictDefence)
}

func TestWave7QuotedSameSite(t *testing.T) {
	post := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	get := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://api.example.test/v1/transfer", Status: 200,
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session(`"Lax"`, true))}}
	e := hardeningOnly(t, Analyze([]models.Exchange{get, post}), VerdictDefence)
	found := false
	for _, d := range e.Defences {
		if d == DefenceSameSite {
			found = true
		}
	}
	if !found {
		t.Fatalf("quoted Lax not a defence: %+v", e)
	}
	get.ResponseHeaders = []models.HeaderRecord{setCookie(session(`"None"`, false))}
	hardeningOnly(t, Analyze([]models.Exchange{get, post}), VerdictWeakCookie)
}
