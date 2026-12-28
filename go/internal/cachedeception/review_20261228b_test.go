package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: a credential name glued to its
// value by '-' (token-abcdefghij) printed verbatim as an identity,
// an endpoint segment and a host label.
func TestReview20261228bCredentialPrefixedLeak(t *testing.T) {
	const value = "abcdefghij"
	for _, tc := range []struct{ id, url string }{
		{"token-" + value, "https://app.example.test/account.css"},
		{"alice", "https://app.example.test/account/token-" + value + ".css"},
		{"alice", "https://token-" + value + ".example.test/account.css"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex(tc.id, "GET", tc.url, 200, privateBody),
		}))
		if strings.Contains(e.Endpoint, value) ||
			strings.Contains(strings.Join(e.Identities, ","), value) ||
			strings.Contains(e.Detail(), value) {
			t.Fatalf("credential-prefixed value leaked for %s %s: %+v / %q",
				tc.id, tc.url, e, e.Detail())
		}
	}
	// Positive controls: short route words stay readable.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account/password-reset.css", 200, privateBody),
	}))
	if !strings.Contains(e.Endpoint, "password-reset") {
		t.Fatalf("route word redacted: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("token-refresh", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if len(e.Identities) != 1 || e.Identities[0] != "token-refresh" {
		t.Fatalf("route-word identity redacted: %+v", e)
	}
}

// Review 2026-12-28 second pass: an encoded delimiter glued to the
// private segment (/account%3f.css, %23, %00 — origins that decode
// and truncate there serve the private page) was not recognised as
// private at all, so a 200 private body stayed uninventoried.
func TestReview20261228bEncodedDelimiterPrivateSegment(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account%3f.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account%23.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account%00.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed || e.Hits != 4 ||
		e.Endpoint != "https://app.example.test/account" || e.Suffix != ".css" {
		t.Fatalf("encoded-delimiter private segment missed/split: %+v", e)
	}
	// Positive controls: a non-private name with the same dressing
	// is ordinary traffic.
	for _, url := range []string{
		"https://app.example.test/accounting%3f.css",
		"https://app.example.test/public%3f.css",
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, privateBody),
		}); len(got) != 0 {
			t.Fatalf("public asset inventoried %s: %+v", url, got)
		}
	}
}

// Review 2026-12-28 second pass: concatenated field names whose
// private part is the suffix (primaryemail, csrftoken,
// ledgerbalance) split into no known part and stayed quiet.
func TestReview20261228bConcatenatedSuffixFields(t *testing.T) {
	for _, body := range []string{
		`{"primaryemail":"a@example.test"}`,
		`{"csrftoken":"x"}`,
		`{"ledgerbalance":42}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s stayed quiet: %+v", body, e)
		}
	}
	// Positive controls: lookalike/public fields stay quiet.
	for _, body := range []string{
		`{"voicemail":true}`,
		`{"tokenizer":true}`,
		`{"emailish":true}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictStaticSuffixServed {
			t.Fatalf("body %s judged private: %+v", body, e)
		}
	}
}
