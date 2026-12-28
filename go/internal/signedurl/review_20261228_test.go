package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review28One(t *testing.T, rawURL, reqBody string) Entry {
	t.Helper()
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: rawURL, Status: 200, RequestBody: reqBody}})
	if len(entries) != 1 {
		t.Fatalf("url %q body %q: %+v", rawURL, reqBody, entries)
	}
	return entries[0]
}

// nginx secure_link (md5= beside expires=) and hash/auth
// spellings beside an expiry are presigned shapes; extra
// duration/epoch parameter spellings prove lifetime.
func TestReview28ProviderSpellings(t *testing.T) {
	e := review28One(t, "https://cdn.example/o?md5=abc123&expires=1893456000", "")
	if e.Verdict != VerdictUnjudgeable {
		t.Fatalf("nginx secure_link: %+v", e)
	}
	e = review28One(t, "https://cdn.example/o?hash=abc123&expires_in=2592000", "")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("hash+expires_in: %+v", e)
	}
	e = review28One(t, "https://cdn.example/o?auth=abc123&valid_for=2592000", "")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("auth+valid_for: %+v", e)
	}
	e = review28One(t, "https://cdn.example/o?sig=abc123&iat=1767225600&deadline=1769817600", "")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("iat+deadline: %+v", e)
	}
	if strings.Contains(e.Detail(), "abc123") {
		t.Fatalf("detail leaked signature: %s", e.Detail())
	}
}

// A presigned URL carried in a request body is the same
// bearer capability as one in a response body.
func TestReview28RequestBodySignedURL(t *testing.T) {
	e := review28One(t, "https://app.example/share",
		`{"link":"https://cdn.example/o?sig=abc123&expires_in=2592000"}`)
	if e.Verdict != VerdictLongLived || e.Endpoint != "https://cdn.example" {
		t.Fatalf("request body: %+v", e)
	}
}
