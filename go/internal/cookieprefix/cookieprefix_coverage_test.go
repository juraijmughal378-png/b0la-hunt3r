package cookieprefix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): sort tiebreaks,
// ID-shaped segments, non-set-cookie headers, planted
// prefix categories and aggregation across identities.
func TestSortAggregationAndEdges(t *testing.T) {
	mk := func(id, method, rawURL string, status int, c models.CookieFlags) models.Exchange {
		ex := exchange(method, rawURL, status, c)
		ex.IdentityLabel = id
		return ex
	}
	hostBad := models.CookieFlags{Prefix: "host"}
	entries := Analyze([]models.Exchange{
		mk("bob", "POST", "https://app.example.test/b", 200, hostBad),
		mk("alice", "GET", "https://app.example.test/b", 200, hostBad),
		mk("alice", "GET", "https://app.example.test/a", 302, hostBad),
		mk("alice", "GET", "https://app.example.test/a", 200,
			models.CookieFlags{Prefix: "secure", Secure: true}),
		mk("alice", "GET", "https://app.example.test/a", 200,
			models.CookieFlags{Prefix: " HOST ", Secure: true, PathPresent: true, PathRoot: true}),
		mk("alice", "GET", "https://app.example.test/users/507f1f77bcf86cd799439011", 200,
			models.CookieFlags{Prefix: "secure"}),
		mk("alice", "GET", "https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000", 200,
			models.CookieFlags{Prefix: "secure"}),
		mk("alice", "GET", "https://app.example.test/users/507f1f77bcf86cd79943901g", 200,
			models.CookieFlags{Prefix: "secure"}),
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/other",
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/html"},
				{Name: "set-cookie", Present: false},
			}},
		mk("alice", "GET", "://bad url", 200, hostBad),
		mk("alice", "GET", "https://app.example.test/", 200,
			models.CookieFlags{Prefix: "planted-secret"}),
	})
	if len(entries) == 0 || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Loud entries sort before quiet; GET /a host violation
	// aggregates the 302 hit.
	var hostA *Entry
	for i := range entries {
		if entries[i].Verdict == VerdictHostViolation && entries[i].Template == "/a" {
			hostA = &entries[i]
		}
	}
	if hostA == nil || hostA.Hits != 1 || hostA.Statuses[0] != 302 {
		t.Fatalf("host /a = %+v", hostA)
	}
	if got := templateOf("https://app.example.test/;jsessionid=ABC"); got != "/" {
		t.Fatalf("templateOf matrix-only = %q", got)
	}
	if isIDShaped("") || isIDShaped("login") {
		t.Fatal("isIDShaped false positive")
	}
}

// Insecure-transport localhost exemptions.
func TestInsecureTransportHosts(t *testing.T) {
	cases := map[string]bool{
		"http://app.example.test/":   true,
		"http://localhost:4000/":     false,
		"http://dev.localhost:4000/": false,
		"http://127.0.0.1:4000/":     false,
		"http://[::1]:4000/":         false,
		"https://app.example.test/":  false,
		"://bad":                     false,
	}
	for raw, want := range cases {
		if got := insecureTransport(raw); got != want {
			t.Fatalf("insecureTransport(%q) = %v, want %v", raw, got, want)
		}
	}
}

// __Host- over plaintext http breaks the contract even
// with every attribute correct.
func TestHostInsecureTransport(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "http://app.example.test/login", 200,
			models.CookieFlags{Prefix: "host", Secure: true, PathPresent: true, PathRoot: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation ||
		len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != "insecure-transport" {
		t.Fatalf("entries = %+v", entries)
	}
}
