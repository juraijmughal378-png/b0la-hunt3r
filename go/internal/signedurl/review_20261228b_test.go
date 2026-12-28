package signedurl

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Alibaba OSS V4 presigning: x-oss-signature beside a
// duration x-oss-expires proves the lifetime.
func TestReview28bOSSV4Spelling(t *testing.T) {
	e := review28One(t, "https://bucket.oss.example/o?x-oss-signature=abc123&x-oss-expires=2592000", "")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("oss v4: %+v", e)
	}
	// Positive control: the expiry spelling alone, with
	// no signature, is not a presigned URL.
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://bucket.oss.example/o?x-oss-expires=2592000", Status: 200}})
	if len(entries) != 0 {
		t.Fatalf("unsigned expiry invented: %+v", entries)
	}
}
