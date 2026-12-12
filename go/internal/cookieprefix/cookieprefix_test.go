package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func exchange(method, rawURL string, status int, cookies ...models.CookieFlags) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice", Method: method, URL: rawURL, Status: status,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "set-cookie", Present: true, Cookies: cookies},
		},
	}
}

func byVerdict(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestHostViolationShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "https://app.example.test/login", 302,
			models.CookieFlags{Prefix: "host", SessionLike: true, PathPresent: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	joined := strings.Join(entries[0].Shapes, ",")
	for _, want := range []string{"missing-secure", "path-not-root"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("shapes = %s, want %s", joined, want)
		}
	}
	if strings.Contains(joined, "domain-present") {
		t.Fatalf("shapes = %s, domain wrongly flagged", joined)
	}
}

func TestHostDomainViolation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/", 200,
			models.CookieFlags{Prefix: "host", Secure: true, PathPresent: true, PathRoot: true, DomainPresent: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation {
		t.Fatalf("entries = %+v", entries)
	}
	if got := strings.Join(entries[0].Shapes, ","); got != "domain-present" {
		t.Fatalf("shapes = %s", got)
	}
}

func TestHostAndSecureOKQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "https://app.example.test/login", 200,
			models.CookieFlags{Prefix: "host", Secure: true, PathRoot: true, PathPresent: true},
			models.CookieFlags{Prefix: "secure", Secure: true}),
	})
	by := byVerdict(entries)
	if e, ok := by[VerdictHostOK]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictSecureOK]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSecureViolationLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/account", 200,
			models.CookieFlags{Prefix: "secure", SessionLike: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecureViolation || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNoPrefixNoSignalAndUnjudgeable(t *testing.T) {
	plain := exchange("GET", "https://app.example.test/", 200,
		models.CookieFlags{SessionLike: true})
	if entries := Analyze([]models.Exchange{plain}); len(entries) != 0 {
		t.Fatalf("plain cookie entries = %+v", entries)
	}
	noFlags := models.Exchange{
		IdentityLabel: "bob", Method: "GET", Status: 200,
		URL:             "https://app.example.test/legacy",
		ResponseHeaders: []models.HeaderRecord{{Name: "set-cookie", Present: true}},
	}
	entries := Analyze([]models.Exchange{noFlags})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	noHeaders := models.Exchange{IdentityLabel: "bob", Method: "GET", Status: 200,
		URL: "https://app.example.test/plain"}
	if entries := Analyze([]models.Exchange{noHeaders}); len(entries) != 0 {
		t.Fatalf("no-header entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictHostViolation, VerdictSecureViolation,
		VerdictHostOK, VerdictSecureOK, VerdictUnjudgeable,
	} {
		e := Entry{Template: "/login", Method: "POST", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 2, Statuses: []int{302},
			Shapes: []string{"missing-secure"}}
		if d := e.Detail(); !strings.Contains(d, "/login") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/session"); got != "/users/{id}/session" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("https://app.example.test/account;jsessionid=ABC"); got != "/account" {
		t.Fatalf("templateOf matrix = %q", got)
	}
}

// Panel round 4 (2026-12-12): wrong-case prefixes,
// insecure transport and path-absent vs path-not-root.
func TestPanelGuards(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/a", 200,
			models.CookieFlags{Prefix: "host-case", Secure: true, PathPresent: true, PathRoot: true}),
		exchange("GET", "https://app.example.test/b", 200,
			models.CookieFlags{Prefix: "secure-case", Secure: true}),
		exchange("GET", "http://app.example.test/c", 200,
			models.CookieFlags{Prefix: "secure", Secure: true}),
		exchange("GET", "http://127.0.0.1:4000/d", 200,
			models.CookieFlags{Prefix: "secure", Secure: true}),
		exchange("GET", "https://app.example.test/e", 200,
			models.CookieFlags{Prefix: "host", Secure: true}),
	})
	by := byVerdict(entries)
	caseHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictCaseMismatch {
			if !e.Loud {
				t.Fatalf("case mismatch quiet: %+v", e)
			}
			caseHits += e.Hits
		}
	}
	if caseHits != 2 {
		t.Fatalf("case mismatch hits = %d: %+v", caseHits, entries)
	}
	if e, ok := by[VerdictSecureViolation]; !ok ||
		!strings.Contains(strings.Join(e.Shapes, ","), "insecure-transport") {
		t.Fatalf("insecure transport = %+v", entries)
	}
	if e, ok := by[VerdictSecureOK]; !ok || e.Loud {
		t.Fatalf("loopback secure-ok = %+v", entries)
	}
	if e, ok := by[VerdictHostViolation]; !ok ||
		!strings.Contains(strings.Join(e.Shapes, ","), "path-absent") {
		t.Fatalf("path absent = %+v", entries)
	}
	if d := by[VerdictCaseMismatch].Detail(); !strings.Contains(d, "case-sensitively") {
		t.Fatalf("detail = %s", d)
	}
}
