package isolationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave45 DC reviewer second pass: a percent-encoded or
// fullwidth scheme/authority made net/url reject or split
// the recording, so an https HTML page with no COOP was
// invisible instead of loud.
func TestWave45DCAuthoritySpellingsJudged(t *testing.T) {
	for _, raw := range []string{
		"https://%65xample.test/dashboard",
		"ｈttps://example.test/dashboard",
		"https://ｅｘａｍｐｌｅ.test/dashboard",
		"https://user＠example.test/dashboard",
		"https://example.test：443/dashboard",
	} {
		p := page()
		p.URL = raw
		entries := Analyze([]models.Exchange{p})
		e, ok := verdicts(entries)[VerdictCOOPMissing]
		if !ok || !e.Loud || e.Template != "/dashboard" {
			t.Errorf("%q: %+v, want loud COOP missing on /dashboard", raw, entries)
		}
	}
	// The spellings are one origin: hits aggregate.
	var exchanges []models.Exchange
	for _, raw := range []string{
		"https://example.test/dashboard",
		"https://%65xample.test/dashboard",
		"https://example.test：443/dashboard",
		"https://xn--mnchen-3ya.de/dashboard",
		"https://münchen.de/dashboard",
		"https://xn--80ak6aa92e.com/dashboard",
		"https://apple.com/dashboard",
	} {
		p := page()
		p.URL = raw
		exchanges = append(exchanges, p)
	}
	entries := Analyze(exchanges)
	// example.test x3, münchen x2, apple x2.
	if len(entries) != 3 {
		t.Fatalf("origin spellings split: %+v", entries)
	}
	hits := map[int]bool{}
	for _, e := range entries {
		hits[e.Hits] = true
	}
	if !hits[3] || !hits[2] {
		t.Fatalf("hits = %+v, want groups of 3/2/2", entries)
	}
	// A percent-encoded userinfo separator stays userinfo:
	// %40 in the userinfo must not move the host boundary.
	p := page()
	p.URL = "https://user%40evil.test@example.test/dashboard"
	if origin, ok := canonicalOrigin(p.URL); !ok || origin != "https://example.test" {
		t.Fatalf("userinfo origin = %q ok=%v", origin, ok)
	}
}

// Sensor / document-domain / sync-xhr wildcard grants are
// sensitive: they were absent from the feature list, so
// the grant produced no verdict.
func TestWave45DCSensitiveFeaturesExtended(t *testing.T) {
	entries := Analyze([]models.Exchange{page(
		hv("cross-origin-opener-policy", "same-origin"),
		hv("permissions-policy",
			"accelerometer=*, gyroscope=*, magnetometer=*, "+
				"ambient-light-sensor=*, document-domain=*, sync-xhr=*"),
	)})
	e, ok := verdicts(entries)[VerdictPermissionsWildcard]
	if !ok || !e.Loud || len(e.Features) != 6 {
		t.Fatalf("entries = %+v, want loud wildcard with 6 features", entries)
	}
	// Scoped grants of the same features stay quiet.
	entries = Analyze([]models.Exchange{page(
		hv("cross-origin-opener-policy", "same-origin"),
		hv("permissions-policy", "accelerometer=(self), document-domain=()"),
	)})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; ok {
		t.Fatalf("scoped sensor grant flagged: %+v", entries)
	}
}

// Hand-built Detail: template bounded like Analyze's,
// features/statuses deduplicated, impossible statuses
// dropped.
func TestWave45DCDetailBoundedDedup(t *testing.T) {
	e := Entry{Method: "GET", Verdict: VerdictPermissionsWildcard,
		Template:   "/" + strings.Repeat("segment/", 300),
		Features:   []string{"camera", "camera", "accelerometer"},
		Identities: []string{"alice", "alice"},
		Statuses:   []int{200, 200, -1, 99999}, Hits: 1}
	d := e.Detail()
	if len([]rune(d)) > 900 {
		t.Fatalf("detail unbounded: %d runes", len([]rune(d)))
	}
	if strings.Count(d, "camera") != 1 || strings.Contains(d, "99999") ||
		strings.Contains(d, "-1") || !strings.Contains(d, "accelerometer") {
		t.Fatalf("detail = %q", d)
	}
}
