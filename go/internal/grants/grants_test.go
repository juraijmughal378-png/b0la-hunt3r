package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, reqBody, respBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   reqBody,
		ResponseBody:  respBody,
	}
}

func TestFollowCreationFromPath(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9, "document_id": 123}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 grant, got %d", len(got))
	}
	g := got[0]
	if g.Kind != "follow" || g.ObjectID != "123" || g.Beneficiary != BeneficiarySelf {
		t.Errorf("grant = %+v", g)
	}
	if g.Verdict != VerdictUnvalidated {
		t.Errorf("verdict = %q, want %q", g.Verdict, VerdictUnvalidated)
	}
}

func TestSubscribeViaBodyAction(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/notifications", 200, `{"action": "subscribe", "document_id": "550e8400-e29b-41d4-a716-446655440000"}`, `{"ok": true}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 grant, got %d", len(got))
	}
	if got[0].Kind != "subscribe" || got[0].ObjectID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("grant = %+v", got[0])
	}
}

func TestGetIsNotAGrant(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/documents/123/follow", 200, "", `{"followers": 3}`),
		ex("alice", "GET", "/api/documents/123", 200, "", `{"id": 123}`),
	})
	if len(got) != 0 {
		t.Errorf("want 0 grants for reads, got %d: %+v", len(got), got)
	}
}

func TestExportAloneIsNotAGrant(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/export", 200, "", `{"url": "/dl/1"}`),
	})
	if len(got) != 0 {
		t.Errorf("one-off export must not be a grant, got %+v", got)
	}
}

func TestCreatingANotificationIsNotAGrant(t *testing.T) {
	// A bare notification create names no object and no grant
	// action — it is a message, not a standing grant.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/notifications", 201, `{"title": "hello"}`, `{"id": 4}`),
	})
	if len(got) != 0 {
		t.Errorf("notification create must not be a grant, got %+v", got)
	}
	// The same collection noun WITH a named object is an alert
	// grant on that object.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/alerts", 201, `{"threshold": "change"}`, `{"id": 5}`),
	})
	if len(got) != 1 || got[0].Kind != "alert" || got[0].ObjectID != "123" {
		t.Errorf("alert on a named object must be a grant, got %+v", got)
	}
}

func TestScheduledExportIsAGrant(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/export/schedule", 201, `{"frequency": "daily"}`, `{"id": 5}`),
	})
	if len(got) != 1 || got[0].Kind != "schedule" || got[0].ObjectID != "123" {
		t.Errorf("scheduled export must be a grant, got %+v", got)
	}
}

func TestOutlivesRevocation(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", `{"ok": true}`),
		// The digest still delivers the document after revocation.
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123, "title": "secret plan"}]}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 grant, got %d", len(got))
	}
	if got[0].Verdict != VerdictOutlivesRevocation {
		t.Errorf("verdict = %q, want %q", got[0].Verdict, VerdictOutlivesRevocation)
	}
	if got[0].RevokedIndex != 1 {
		t.Errorf("RevokedIndex = %d, want 1", got[0].RevokedIndex)
	}
}

func TestRevokedCleanly(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		ex("alice", "DELETE", "/api/documents/123/follow", 200, "", `{"ok": true}`),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": []}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 grant, got %d", len(got))
	}
	if got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("verdict = %q, want %q", got[0].Verdict, VerdictRevokedCleanly)
	}
}

func TestDeleteSubscriptionRecordRevokes(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follows", 201, `{"document_id": 123}`, `{"id": 456}`),
		ex("alice", "DELETE", "/api/follows/456", 200, "", `{"ok": true}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 grant, got %d", len(got))
	}
	if got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("verdict = %q, want %q (subscription-record DELETE)", got[0].Verdict, VerdictRevokedCleanly)
	}
}

func TestUnfollowBodyActionRevokes(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		ex("alice", "POST", "/api/notifications", 200, `{"action": "unfollow", "document_id": 123}`, `{"ok": true}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("body-action unfollow must revoke, got %+v", got)
	}
}

func TestRevalidated(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		ex("alice", "GET", "/api/documents/123", 403, "", `{"error": "forbidden"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevalidated {
		t.Errorf("later 403 on the object must revalidate, got %+v", got)
	}
}

func TestCreationRefusedIsInconclusive(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 403, "", `{"error": "forbidden"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictInconclusive {
		t.Errorf("refused creation must be inconclusive, got %+v", got)
	}
}

func TestUnscopedGrantIsInconclusive(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/digest/subscribe", 200, `{"frequency": "daily"}`, `{"id": 7}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictInconclusive || got[0].ObjectID != "" {
		t.Errorf("grant with no object ID must be inconclusive, got %+v", got)
	}
}

func TestShareAndWebhookBeneficiaries(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/share", 200, `{"user_id": 7}`, `{"ok": true}`),
		ex("alice", "POST", "/api/webhooks", 201, `{"url": "https://example.com/hook", "document_id": 123}`, `{"id": 3}`),
	})
	if len(got) != 2 {
		t.Fatalf("want 2 grants, got %d", len(got))
	}
	if got[0].Kind != "share" || got[0].Beneficiary != BeneficiaryOther {
		t.Errorf("share grant = %+v", got[0])
	}
	if got[1].Kind != "webhook" || got[1].Beneficiary != BeneficiaryExternal {
		t.Errorf("webhook grant = %+v", got[1])
	}
}

func TestShortNumericIDDeliveryNeedsIDField(t *testing.T) {
	// {"count": 3} must NOT count as delivery of object "3".
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/3/follow", 201, "", `{"id": 9}`),
		ex("alice", "POST", "/api/documents/3/unfollow", 200, "", `{"ok": true}`),
		ex("alice", "GET", "/api/stats", 200, "", `{"count": 3, "views": 10}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("bare count must not count as delivery, got %+v", got)
	}
	// {"id": 3} in a later response DOES count.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/3/follow", 201, "", `{"id": 9}`),
		ex("alice", "POST", "/api/documents/3/unfollow", 200, "", `{"ok": true}`),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"id": 3, "title": "x"}]}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Errorf("id-field delivery must flag, got %+v", got)
	}
}

func TestOtherIdentityTrafficIgnored(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		// Bob unfollowing the same object is not alice's revocation.
		ex("bob", "POST", "/api/documents/123/unfollow", 200, "", `{"ok": true}`),
		ex("bob", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated {
		t.Errorf("other identities must not affect the grant, got %+v", got)
	}
}

func TestPutUpsertSubscribe(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "PUT", "/api/documents/123/subscription", 200, `{"frequency": "daily"}`, `{"ok": true}`),
	})
	if len(got) != 1 || got[0].Kind != "subscribe" {
		t.Errorf("PUT upsert subscribe must be a grant, got %+v", got)
	}
}

func TestDetailMentionsVerdict(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", `{"ok": true}`),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 grant, got %d", len(got))
	}
	d := got[0].Detail()
	if d == "" {
		t.Errorf("Detail must not be empty")
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 400)
	for i := 0; i < 100; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
			ex("alice", "GET", "/api/documents/123", 200, "", `{"id": 123}`),
			ex("bob", "POST", "/api/documents/456/subscribe", 200, `{"document_id": 456}`, `{"ok": true}`),
			ex("bob", "GET", "/api/digest", 200, "", `{"items": []}`),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
