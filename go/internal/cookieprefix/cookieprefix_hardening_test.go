package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-16 (Week-5 FP-killer): every
// loopback spelling a browser treats as potentially
// trustworthy must be exempt from the insecure-transport
// shape, and lookalike hosts must not be. Bugs were
// confirmed failing before fixes.

func TestHardeningLoopbackSpellingsExempt(t *testing.T) {
	hostOK := models.CookieFlags{
		Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true,
	}
	for _, raw := range []string{
		"http://127.0.0.1:4000/",
		"http://127.0.0.2:4000/",  // whole 127/8 is loopback
		"http://127.53.0.9:4000/", // ditto
		"http://[::1]:4000/",
		"http://localhost:4000/",
		"http://localhost.:4000/",     // trailing-dot FQDN form
		"http://dev.localhost.:4000/", // ditto, subdomain
		"http://LOCALHOST:4000/",
		"https://app.example.test/", // secure transport anywhere
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", raw, 200, hostOK),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostOK {
			t.Fatalf("url %s entries = %+v, want host-ok", raw, entries)
		}
	}
	// Lookalikes are not loopback and keep the violation.
	for _, raw := range []string{
		"http://localhost.evil.example/",
		"http://evil-localhost.example/",
		"http://127.0.0.1.evil.example/",
		"http://128.0.0.1/",
		"http://l\u043ecalhost.example/", // Cyrillic о lookalike
		"http://app.example.test/",
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", raw, 200, hostOK),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation {
			t.Fatalf("url %s entries = %+v, want host violation", raw, entries)
		}
		if !strings.Contains(strings.Join(entries[0].Shapes, ","),
			"insecure-transport") {
			t.Fatalf("url %s shapes = %v, want insecure-transport",
				raw, entries[0].Shapes)
		}
	}
}

// Prefix-category shapes: unknown categories are not this
// module's business, case/space variants of the recorded
// category still judge (recorder normalisation drift), and
// a case-mismatch cookie over http stays a case mismatch.
func TestHardeningPrefixCategoryShapes(t *testing.T) {
	for _, prefix := range []string{"", "hostx", "secure-", "__Host-", "h"} {
		entries := Analyze([]models.Exchange{
			exchange("GET", "https://app.example.test/", 200,
				models.CookieFlags{Prefix: prefix}),
		})
		if len(entries) != 0 {
			t.Fatalf("prefix %q entries = %+v, want none", prefix, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		exchange("GET", "http://app.example.test/", 200,
			models.CookieFlags{Prefix: "host-case", Secure: true,
				PathPresent: true, PathRoot: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCaseMismatch {
		t.Fatalf("host-case over http entries = %+v", entries)
	}
	// Every broken rule at once names every shape, once.
	entries = Analyze([]models.Exchange{
		exchange("GET", "http://app.example.test/", 200,
			models.CookieFlags{Prefix: "host", DomainPresent: true}),
	})
	if len(entries) != 1 {
		t.Fatalf("all-broken entries = %+v", entries)
	}
	joined := strings.Join(entries[0].Shapes, ",")
	for _, want := range []string{
		"insecure-transport", "missing-secure",
		"domain-present", "path-absent",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("shapes = %s, missing %s", joined, want)
		}
	}
}

// Boundary/huge shapes: many cookies in one header aggregate
// by verdict, header-name case/space drift still judges,
// absent headers and zero exchanges stay quiet.
func TestHardeningBoundaryShapes(t *testing.T) {
	cookies := make([]models.CookieFlags, 0, 5000)
	for i := 0; i < 5000; i++ {
		cookies = append(cookies, models.CookieFlags{
			Prefix: "secure", Secure: i%2 == 0,
		})
	}
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/", 200, cookies...),
	})
	by := byVerdict(entries)
	if by[VerdictSecureOK].Hits != 2500 ||
		by[VerdictSecureViolation].Hits != 2500 {
		t.Fatalf("huge cookie list entries = %+v", entries)
	}
	// Header name with surrounding space (recorder drift).
	ex := exchange("GET", "https://app.example.test/", 200,
		models.CookieFlags{Prefix: "secure"})
	ex.ResponseHeaders[0].Name = " Set-Cookie "
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
		entries[0].Verdict != VerdictSecureViolation {
		t.Fatalf("spaced header name entries = %+v", entries)
	}
	// Not-present header and zero exchange stay quiet.
	ex.ResponseHeaders[0].Present = false
	if entries := Analyze([]models.Exchange{ex, {}}); len(entries) != 0 {
		t.Fatalf("absent header entries = %+v", entries)
	}
}
