package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (2026-12-16): adversarial FP/TP/boundary cases.

// Acronym-prefixed private fields (IDToken, APIToken) are private
// field names; tokenizer/secretary-style words stay quiet.
func TestHardeningAcronymPrivateFields(t *testing.T) {
	for _, body := range []string{
		`{"IDToken":"x"}`, `{"APIToken":"x"}`, `{"user":{"OAuthToken":"x"}}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s verdict = %s, want loud", body, e.Verdict)
		}
	}
	for _, body := range []string{`{"tokenizer":"x"}`, `{"emailish":"x"}`} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictStaticSuffixServed {
			t.Fatalf("body %s verdict = %s, want quiet served", body, e.Verdict)
		}
	}
}

// Default-port and trailing-dot host spellings, and private-segment
// case in a non-final segment, group as one endpoint.
func TestHardeningEndpointGroupingSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test:443/Account/avatar.png", 200, ""),
		ex("alice", "GET", "https://app.example.test./account/avatar.png", 200, ""),
		ex("alice", "GET", "https://APP.example.test/account/avatar.png", 404, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Endpoint != "https://app.example.test/account/avatar" {
		t.Fatalf("entries = %+v, want one grouped endpoint, 3 hits", entries)
	}
}

// A matrix parameter on a non-final segment (a session id) and
// decoded separators/controls never land in the endpoint or Detail.
func TestHardeningEndpointNeverCarriesMatrixOrControls(t *testing.T) {
	const secret = "session-secret-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account;jsessionid="+secret+"/avatar.png", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account/a%2fb%0aFAKE.css", 200, privateBody),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Detail(), secret) {
			t.Fatalf("matrix value leaked: %+v", e)
		}
		if strings.Contains(e.Endpoint, "\n") || strings.Contains(e.Detail(), "\n") {
			t.Fatalf("control forged a line: %+v", e)
		}
		if strings.Contains(e.Endpoint, "/a/b") {
			t.Fatalf("decoded slash forged path segments: %q", e.Endpoint)
		}
	}
}

// Backslash spellings a browser would normalise still inventory;
// a tab inside the URL is browser cleanup, not a different path.
func TestHardeningBackslashAndTabURLs(t *testing.T) {
	for _, raw := range []string{
		`https:\\app.example.test\account.css`,
		`https://app.example.test/account\.css`,
		"https://app.example.test/acc\tount.css",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200, privateBody)})
		if len(entries) != 1 || entries[0].Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("url %q entries = %+v, want loud", raw, entries)
		}
	}
}

// Huge recordings group exactly; a huge private JSON body with the
// private field at the end still reads loud.
func TestHardeningHuge(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 5000; i++ {
		exchanges = append(exchanges, ex("alice", "GET", "https://app.example.test/account.css", 200, ""))
	}
	if entries := Analyze(exchanges); len(entries) != 1 || entries[0].Hits != 5000 {
		t.Fatalf("entries = %+v", entries)
	}
	body := `{"pad":"` + strings.Repeat("x", 1<<20) + `","email":"a@example.test"}`
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, body),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf("huge body verdict = %s", e.Verdict)
	}
}
