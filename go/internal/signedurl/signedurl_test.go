package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, ResponseBody: resp}
}

func TestLongLivedDurationInResponse(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/files/1/download", 200,
			`{"url":"https://bucket.example.test/private/secret-object.pdf?X-Amz-Expires=2592000&X-Amz-Signature=secret-value"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("entries=%+v", entries)
	}
	d := entries[0].Detail()
	if strings.Contains(d, "secret-value") || strings.Contains(d, "secret-object") {
		t.Fatalf("value/path leaked: %s", d)
	}
}

func TestShortExtendedNoExpiryUnjudgeable(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://b1.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x", 200, ""),
		ex("alice", "GET", "https://b2.example.test/o?X-Amz-Expires=172800&X-Amz-Signature=x", 200, ""),
		ex("alice", "GET", "https://b3.example.test/o?Signature=x", 200, ""),
		ex("alice", "GET", "https://b4.example.test/o?Expires=1893456000&Signature=x", 200, ""),
		// Unsigned URL with an expiry-looking param: not presigned.
		ex("alice", "GET", "https://b5.example.test/o?Expires=1893456000", 200, ""),
	})
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	for _, want := range []string{VerdictShortLived, VerdictExtended, VerdictNoExpiry, VerdictUnjudgeable} {
		if !seen[want] {
			t.Fatalf("missing %s: %+v", want, entries)
		}
	}
	if len(entries) != 4 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestPairedTimestamps(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// X-Amz-Date 2026-01-01T00:00:00Z = 1767225600; +30d expiry.
		ex("alice", "GET", "https://b.example.test/o?X-Amz-Date=20260101T000000Z&Expires=1769817600&Signature=x", 200, ""),
		// Azure SAS st/se 2 days apart.
		ex("alice", "GET", "https://c.example.test/o?st=2026-01-01T00:00:00Z&se=2026-01-03T00:00:00Z&sig=x", 200, ""),
	})
	if len(entries) != 2 || entries[0].Verdict != VerdictLongLived ||
		entries[1].Verdict != VerdictExtended {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestQuiet(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil flagged: %+v", entries)
	}
}
