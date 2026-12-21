package csrfguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave35 second pass (2026-12-20): reviewer re-check of the
// wave7 hardening. CDN-added x-* headers beyond the cloud
// prefixes are not a defence, non-x- token header spellings
// are, more dangerous verbs (and a dangerous ?action=) defeat
// the low-risk reading, credential name=value segments never
// print, a doubly-quoted SameSite is invalid not strong, and
// cookie posture does not leak across schemes or spellings
// of one loopback origin.
func TestWave35CDNHeadersNotDefence(t *testing.T) {
	for _, name := range []string{
		"x-vercel-id", "x-vercel-forwarded-for", "x-netlify-request-id",
		"x-akamai-edgescape", "x-fastly-request-id", "x-cache",
		"x-served-by", "x-client-data", "x-request-start",
		"x-queue-start", "x-railway-request-id",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		hardeningOnly(t, entries, VerdictNoDefence)
	}
}

func TestWave35NonXTokenHeaders(t *testing.T) {
	for _, name := range []string{
		"anti-forgery-token", "antiforgery-token",
		"authenticity-token", "csrf", "xsrf",
		"_RequestVerificationToken",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		e := hardeningOnly(t, entries, VerdictDefence)
		if len(e.Defences) != 1 || e.Defences[0] != DefenceTokenHeader {
			t.Fatalf("%s defences=%v", name, e.Defences)
		}
	}
}

func TestWave35DangerousVerbsAndActionQueryDefeatLowRisk(t *testing.T) {
	for _, path := range []string{
		"/analytics/add-user", "/telemetry/edit-profile",
		"/beacon/charge-card", "/metrics/send-money",
		"/ping/assign-role", "/tracking/disable-account",
		"/analytics/modify", "/telemetry/change-plan",
		"/beacon/cancel-subscription", "/metrics/close-account",
		"/analytics/events?action=delete-user",
		"/telemetry/collect?op=transfer",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200)})
		hardeningOnly(t, entries, VerdictNoDefence)
	}
	// Short dangerous words must not fire glued inside
	// ordinary route words, and a benign action stays quiet.
	for _, path := range []string{
		"/analytics/address-lookup", "/telemetry/sender-stats",
		"/beacon/banner-view", "/analytics/events?action=view",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200)})
		hardeningOnly(t, entries, VerdictDefence)
	}
}

func TestWave35CredentialPairSegmentsRedacted(t *testing.T) {
	for _, seg := range []string{
		"api_key=huntersecret", "access-token=huntersecret",
		"client_secret=huntersecret", "pass=huntersecret",
		"key=huntersecret", "session-id=huntersecret",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/"+seg, 200)})
		e := hardeningOnly(t, entries, VerdictNoDefence)
		if strings.Contains(e.Template, "huntersecret") {
			t.Fatalf("%s leaked in template %q", seg, e.Template)
		}
	}
}

func TestWave35DoublyQuotedSameSiteInvalid(t *testing.T) {
	post := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	for _, value := range []string{`''Lax''`, `"'Lax'"`, `'Lax"`} {
		get := models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://api.example.test/v1/transfer", Status: 200,
			RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
			ResponseHeaders: []models.HeaderRecord{setCookie(session(value, true))}}
		entries := Analyze([]models.Exchange{get, post})
		hardeningOnly(t, entries, VerdictWeakCookie)
		for _, e := range entries {
			for _, d := range e.Defences {
				if d == DefenceSameSite {
					t.Fatalf("%q counted as SameSite defence: %+v", value, e)
				}
			}
		}
	}
}

func TestWave35PostureDoesNotLeakAcrossScheme(t *testing.T) {
	// SameSite=Lax set over http must not defend the https
	// endpoint (different origin), and vice versa.
	get := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "http://api.example.test/v1/transfer", Status: 200,
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session("lax", true))}}
	entries := Analyze([]models.Exchange{get,
		cookiePost("alice", "https://api.example.test/v1/transfer", 200)})
	hardeningOnly(t, entries, VerdictNoDefence)
}

func TestWave35LoopbackSpellingsSharePosture(t *testing.T) {
	for _, host := range []string{"127.1", "0x7f.0.0.1", "0177.0.0.1", "2130706433"} {
		get := models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "http://" + host + "/v1/transfer", Status: 200,
			RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
			ResponseHeaders: []models.HeaderRecord{setCookie(session("lax", true))}}
		entries := Analyze([]models.Exchange{get,
			cookiePost("alice", "http://localhost/v1/transfer", 200)})
		e := hardeningOnly(t, entries, VerdictDefence)
		found := false
		for _, d := range e.Defences {
			if d == DefenceSameSite {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s posture did not govern localhost: %+v", host, e)
		}
	}
}

func TestWave35PercentHostTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api%2eexample.test/v1/transfer", 200)})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if e.Template != "/v1/transfer" {
		t.Fatalf("percent-host template=%q", e.Template)
	}
}

func TestWave35IdentityCommaCannotForgeList(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice, bob", "https://api.example.test/v1/transfer", 200)})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if len(e.Identities) != 1 || strings.Contains(e.Identities[0], ",") {
		t.Fatalf("identities=%q", e.Identities)
	}
	if strings.Contains(e.Detail(), "alice, bob") {
		t.Fatalf("detail forged identity list: %q", e.Detail())
	}
}
