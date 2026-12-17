package csrfguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40: invalid header names are not defences,
// host spellings canonicalise for posture/aggregation while
// a different port stays a different origin, and matrix /
// control shapes never leak or inject.

func TestWave40InvalidHeaderNamesNotDefence(t *testing.T) {
	for _, name := range []string{
		"x-foo bar", "x-foo:bar", "x-csrf-token\nFAKE", "origin:",
		"x-foo\x00bar", "x-foo/bar",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		if len(byVerdict(entries, VerdictNoDefence)) != 1 {
			t.Fatalf("header %q counted as defence: %+v", name, entries)
		}
	}
	// An invalid cookie header name is not a cookie header:
	// no ambient credential is evidenced, so nothing judges.
	ex := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	ex.RequestHeaders = []models.HeaderRecord{hdr("cookie:")}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("invalid cookie header entries = %+v", entries)
	}
	// Padded / upper-case valid names still count.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200, " X-CSRF-Token ")})
	if len(byVerdict(entries, VerdictDefence)) != 1 {
		t.Fatalf("padded token header entries = %+v", entries)
	}
}

func TestWave40HostCanonicalisation(t *testing.T) {
	get := models.Exchange{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             "https://app.example.test./v1/transfer",
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session("lax", true))},
	}
	// Trailing dot + explicit default port: same origin, the
	// SameSite posture governs.
	entries := Analyze([]models.Exchange{get,
		cookiePost("alice", "https://app.example.test:443/v1/transfer", 200)})
	if len(byVerdict(entries, VerdictDefence)) != 1 ||
		len(byVerdict(entries, VerdictNoDefence)) != 0 {
		t.Fatalf("canonical host posture entries = %+v", entries)
	}
	// A non-default port is a different origin: posture from
	// the default-port origin must not silence it.
	entries = Analyze([]models.Exchange{get,
		cookiePost("alice", "https://app.example.test:8443/v1/transfer", 200)})
	if len(byVerdict(entries, VerdictNoDefence)) != 1 {
		t.Fatalf("cross-port posture leak entries = %+v", entries)
	}
	// Aggregation: trailing-dot and default-port spellings
	// are one entry, not two identical-looking ones.
	entries = Analyze([]models.Exchange{
		cookiePost("alice", "https://app.example.test./v1/transfer", 200),
		cookiePost("bob", "https://app.example.test:443/v1/transfer", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("host spelling split entries = %+v", entries)
	}
}

func TestWave40TemplateMatrixAndControl(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice",
			"https://api.example.test/v1/transfer;jsessionid=SHORTSECRET", 200)})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if e.Template != "/v1/transfer" ||
		strings.Contains(e.Detail(), "SHORTSECRET") {
		t.Fatalf("matrix param leaked: template=%q detail=%q", e.Template, e.Detail())
	}
	entries = Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/trans%0Afer", 200)})
	e = hardeningOnly(t, entries, VerdictNoDefence)
	if strings.Contains(e.Template, "\n") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("control injection: template=%q", e.Template)
	}
}

func TestWave40IdentityMethodPadding(t *testing.T) {
	a := cookiePost(" alice\nFAKE loud line", "https://api.example.test/v1/transfer", 200)
	a.Method = " po\x00st "
	b := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	c := cookiePost("", "https://api.example.test/v1/transfer", 200)
	entries := Analyze([]models.Exchange{a, b, c})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if e.Hits != 3 || e.Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "\n") {
		t.Fatalf("detail injection: %q", e.Detail())
	}
	for _, id := range e.Identities {
		if id == "" || id != strings.TrimSpace(id) {
			t.Fatalf("identity not normalised: %q", e.Identities)
		}
	}
}

func TestWave40LowRiskLookalikesAndHuge(t *testing.T) {
	for _, path := range []string{
		"/api/analytics-transfer", "/transfer/analytics",
		"/logout/settings", "/api/ping/password",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200)})
		if len(byVerdict(entries, VerdictNoDefence)) != 1 {
			t.Fatalf("dangerous path %s silenced: %+v", path, entries)
		}
	}
	// Genuine beacon stays quiet.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/api/telemetry", 200)})
	if len(byVerdict(entries, VerdictNoDefence)) != 0 {
		t.Fatalf("telemetry loud: %+v", entries)
	}
	// Huge header list / path: no panic, token segment folds.
	ex := cookiePost("alice", "https://api.example.test/v1/"+
		strings.Repeat("aB3x", 20000)+"/transfer", 200)
	for i := 0; i < 5000; i++ {
		ex.RequestHeaders = append(ex.RequestHeaders, hdr("x-pad"))
	}
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "aB3x") {
		t.Fatalf("huge entries template len=%d", len(entries[0].Template))
	}
}
