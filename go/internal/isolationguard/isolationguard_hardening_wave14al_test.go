package isolationguard

// Hardening wave 14 AL (2026-12-20): Permissions-Policy
// hits count responses (not features/headers) and the
// last duplicate directive wins; duplicate COOP/CORP/
// COEP values judged fail-closed across all recorded
// values; compound credential-pair template redaction;
// http-on-loopback secure-context COOP-missing;
// inet_aton origin folding.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave14ALPermissionsHitsCountResponses(t *testing.T) {
	// One response granting two features to * is one hit.
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", "camera=*, microphone=*")),
	})
	e := verdicts(entries)[VerdictPermissionsWildcard]
	if e.Hits != 1 || len(e.Features) != 2 {
		t.Fatalf("entry = %+v, want 1 hit, 2 features", e)
	}
	// The same grant repeated in a second header is
	// still one response, one hit.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", "camera=*"),
			hv("permissions-policy", "camera=*")),
	})
	e = verdicts(entries)[VerdictPermissionsWildcard]
	if e.Hits != 1 || len(e.Features) != 1 {
		t.Fatalf("entry = %+v, want 1 hit, 1 feature", e)
	}
	// Two responses are two hits.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", "camera=*")),
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", "microphone=*")),
	})
	e = verdicts(entries)[VerdictPermissionsWildcard]
	if e.Hits != 2 || len(e.Features) != 2 {
		t.Fatalf("entry = %+v, want 2 hits, 2 features", e)
	}
}

func TestWave14ALPermissionsLastDirectiveWins(t *testing.T) {
	// Structured-field dictionary: a repeated directive's
	// last occurrence wins, within one header and across
	// combined headers.
	for _, headers := range [][]models.HeaderRecord{
		{hv("permissions-policy", "camera=*, camera=()")},
		{hv("permissions-policy", "camera=*"),
			hv("permissions-policy", "camera=()")},
		{hv("permissions-policy", "camera=*, microphone=*"),
			hv("permissions-policy", "camera=(self)")},
	} {
		resp := append([]models.HeaderRecord{
			hv("cross-origin-opener-policy", "same-origin")}, headers...)
		e, ok := verdicts(Analyze([]models.Exchange{page(resp...)}))[VerdictPermissionsWildcard]
		if len(headers) == 2 && strings.Contains(headers[0].Value, "microphone") {
			// microphone wildcard survives; camera does not.
			if !ok || len(e.Features) != 1 || e.Features[0] != "microphone" {
				t.Fatalf("entry = %+v ok=%v, want only microphone", e, ok)
			}
			continue
		}
		if ok {
			t.Fatalf("headers %v: entry = %+v, want no wildcard verdict", headers, e)
		}
	}
	// Last wins in the granting direction too.
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", "camera=(), camera=*")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; !ok {
		t.Fatalf("entries = %+v, want wildcard verdict", entries)
	}
}

func TestWave14ALDuplicatePolicyHeadersFailClosed(t *testing.T) {
	// A second COOP: unsafe-none must not hide behind a
	// first isolating value (browsers combine duplicates).
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("cross-origin-opener-policy", "unsafe-none")),
	})
	if _, ok := verdicts(entries)[VerdictCOOPUnsafeNone]; !ok {
		t.Fatalf("entries = %+v, want coop unsafe-none", entries)
	}
	if _, ok := verdicts(entries)[VerdictIsolated]; ok {
		t.Fatalf("entries = %+v, must not also claim isolated", entries)
	}
	// Two isolating values still claim isolation.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("cross-origin-opener-policy", "same-origin-allow-popups")),
	})
	if _, ok := verdicts(entries)[VerdictIsolated]; !ok {
		t.Fatalf("entries = %+v, want isolated", entries)
	}
	// COEP in a second header beside unsafe COOP fires;
	// a restricting COEP value hidden behind unsafe-none
	// COEP still counts as an embedder policy.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "unsafe-none"),
			hv("cross-origin-embedder-policy", "unsafe-none"),
			hv("cross-origin-embedder-policy", "require-corp")),
	})
	if _, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; !ok {
		t.Fatalf("entries = %+v, want coep-without-coop", entries)
	}
	// A second CORP: cross-origin on an authenticated
	// response must not hide behind same-origin.
	ex := page(hv("cross-origin-opener-policy", "same-origin"),
		hv("cross-origin-resource-policy", "same-origin"),
		hv("cross-origin-resource-policy", "cross-origin"))
	ex.RequestHeaders = []models.HeaderRecord{hp("cookie")}
	entries = Analyze([]models.Exchange{ex})
	if _, ok := verdicts(entries)[VerdictCORPCrossOriginAuth]; !ok {
		t.Fatalf("entries = %+v, want corp cross-origin authenticated", entries)
	}
}

func TestWave14ALCompoundCredentialPairsRedacted(t *testing.T) {
	for _, seg := range []string{
		"api_key:hunter2x", "sessionid:hunter2x",
		"private_key:hunter2x", "sessionid=hunter2x",
		"api_key=hunter2x", "refresh_token:hunter2x",
		"x-api-key:hunter2x", "session_id=hunter2x",
	} {
		ex := page(hv("cross-origin-opener-policy", "unsafe-none"))
		ex.URL = "https://app.example.test/" + seg
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 ||
			strings.Contains(entries[0].Template+entries[0].Detail(), "hunter2x") {
			t.Fatalf("%q leaked: %+v", seg, entries)
		}
	}
	// Ordinary structure stays readable.
	ex := page(hv("cross-origin-opener-policy", "unsafe-none"))
	ex.URL = "https://app.example.test/password-reset"
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Template != "/password-reset" {
		t.Fatalf("entries = %+v, want /password-reset", entries)
	}
}

func TestWave14ALCOOPMissingHTTPLoopback(t *testing.T) {
	// localhost is a secure context: COOP applies over
	// http there, in every loopback spelling.
	for _, rawURL := range []string{
		"http://localhost:8080/dashboard",
		"http://app.localhost/dashboard",
		"http://127.0.0.1/dashboard",
		"http://127.1/dashboard",
		"http://0x7f000001/dashboard",
		"http://[::1]/dashboard",
	} {
		ex := page()
		ex.URL = rawURL
		entries := Analyze([]models.Exchange{ex})
		if _, ok := verdicts(entries)[VerdictCOOPMissing]; !ok {
			t.Fatalf("%q: entries = %+v, want coop-missing", rawURL, entries)
		}
	}
	// Plain http on a public host is not a secure
	// context: no missing-COOP claim.
	ex := page()
	ex.URL = "http://app.example.test/dashboard"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v, want none for http public host", entries)
	}
}

func TestWave14ALOriginAtonSpellingsFold(t *testing.T) {
	// inet_aton spellings of one host are one origin
	// group, loopback and public alike.
	mk := func(rawURL string) models.Exchange {
		ex := page(hv("cross-origin-opener-policy", "unsafe-none"))
		ex.URL = rawURL
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("https://localhost/dashboard"),
		mk("https://0x7f000001/dashboard"),
		mk("https://127.1/dashboard"),
		mk("https://8.8.8.8/dashboard"),
		mk("https://0x08080808/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 origin groups", entries)
	}
	for _, e := range entries {
		want := 2
		if e.Hits == 3 {
			want = 3
		}
		if e.Hits != want {
			t.Fatalf("entry = %+v, want hits 3 (loopback) or 2 (public)", e)
		}
	}
}

func TestWave14ALDetailScrubTemplateRoot(t *testing.T) {
	d := Entry{Method: "GET", Template: "///",
		Verdict: VerdictIsolated, Hits: 1}.Detail()
	if !strings.Contains(d, "GET / sends") {
		t.Fatalf("detail = %q, want root template rendered as /", d)
	}
}
