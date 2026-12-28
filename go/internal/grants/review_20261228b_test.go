package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (second pass): a subscription-record
// DELETE (/api/follows) whose body explicitly names a
// different object (document_id=999) revoked the grant on
// object 123 anyway — the kind segment alone matched and
// the ambiguous-revocation fallback claimed the earliest
// grant, fabricating a revocation (and, with a later
// delivery, an outlives-revocation signal).
func TestReview28SubscriptionDeleteBodyObjectMismatch(t *testing.T) {
	create := ex("alice", "POST", "/api/documents/123/follow", 201, "", "")
	delivery := ex("alice", "GET", "/api/digest", 200, "",
		`{"items":[{"document_id":123}]}`)

	for _, body := range []string{
		`{"document_id": 999}`,
		`{"documentId": 999}`,
		"document_id=999",
	} {
		got := Analyze([]models.Exchange{create,
			ex("alice", "DELETE", "/api/follows", 200, body, ""),
			delivery})
		if len(got) != 1 || got[0].Verdict != VerdictUnvalidated ||
			got[0].RevokedIndex != -1 || got[0].DeliveryAfterRev {
			t.Errorf("DELETE body %s: got %+v, want unvalidated, never revoked", body, got)
		}
	}

	// Positive controls: the same DELETE naming this
	// object revokes it, and a bare subscription-record
	// DELETE (record ID in the path, or a bare id in the
	// body) still revokes the one matching grant.
	for _, tc := range []struct{ url, body string }{
		{"/api/follows", `{"document_id": 123}`},
		{"/api/follows/456", ""},
		{"/api/follows", `{"id": 456}`},
	} {
		got := Analyze([]models.Exchange{create,
			ex("alice", "DELETE", tc.url, 200, tc.body, "")})
		if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly ||
			got[0].RevokedIndex != 1 {
			t.Errorf("DELETE %s body %s: got %+v, want revoked_cleanly", tc.url, tc.body, got)
		}
	}
}
