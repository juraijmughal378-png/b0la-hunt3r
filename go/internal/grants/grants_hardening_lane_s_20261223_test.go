package grants

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane S 2026-12-23 adversarial review: a case-variant
// token is a different identifier and must not fabricate
// delivery after revocation (hex IDs alone compare
// case-insensitively); long tokens still deliver; dot
// segments resolve; loopback/port host spellings are one
// service; format characters cannot split an identity or
// a method; ordinary words (asia, asian-user) are not
// secrets, glued credentials are; a re-grant on a
// host-less spelling is still a re-grant.

func TestLaneSTokenCaseIsNotDelivery(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"document_id": "AbC12345xYz9"}`, ""),
		ex("alice", "POST", "/api/unfollow", 200,
			`{"document_id": "AbC12345xYz9"}`, ""),
		ex("alice", "GET", "/api/feed", 200, "",
			`{"ref": "abc12345xyz9"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly ||
		got[0].DeliveryAfterRev {
		t.Fatalf("case-variant token fabricated delivery: %+v", got)
	}
	// The exact token still delivers.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"document_id": "AbC12345xYz9"}`, ""),
		ex("alice", "POST", "/api/unfollow", 200,
			`{"document_id": "AbC12345xYz9"}`, ""),
		ex("alice", "GET", "/api/feed", 200, "",
			`{"ref": "AbC12345xYz9"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Fatalf("exact token delivery missed: %+v", got)
	}
	// A UUID in prose still matches across case: hex IDs
	// are case-insensitive.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"document_id": "550E8400-E29B-41D4-A716-446655440000"}`, ""),
		ex("alice", "POST", "/api/unfollow", 200,
			`{"document_id": "550e8400-e29b-41d4-a716-446655440000"}`, ""),
		ex("alice", "GET", "/api/feed", 200, "",
			`delivered 550e8400-e29b-41d4-a716-446655440000 today`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Fatalf("UUID prose delivery missed: %+v", got)
	}
	// A token longer than the token index still delivers
	// by boundary-delimited occurrence.
	long := strings.Repeat("aB3", 50)
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"document_id": "`+long+`"}`, ""),
		ex("alice", "POST", "/api/unfollow", 200,
			`{"document_id": "`+long+`"}`, ""),
		ex("alice", "GET", "/api/feed", 200, "",
			`{"ref": "`+long+`"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Fatalf("long token delivery missed: %+v", got)
	}
}

func TestLaneSDotSegmentsAndHostSpellings(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/x/../documents/123/follow", 201, "", ""),
		ex("alice", "DELETE", "/api/documents/123/follow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Family != "/api/documents/{id}/follow" ||
		got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("dot-segment family/revocation: %+v", got)
	}
	// Loopback spellings are one service.
	got = Analyze([]models.Exchange{
		ex("alice", "POST",
			"http://localhost:8080/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST",
			"http://127.0.0.1:8080/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("loopback split lifetime: %+v", got)
	}
	// A default port with leading zeros is the default port.
	got = Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://lab.example:0443/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST",
			"https://lab.example/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("port spelling split lifetime: %+v", got)
	}
	// A genuinely different host still fabricates nothing.
	got = Analyze([]models.Exchange{
		ex("alice", "POST",
			"http://a.example/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST",
			"http://b.example/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated {
		t.Fatalf("cross-host revocation fabricated: %+v", got)
	}
}

func TestLaneSFormatCharsDoNotSplit(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("al\u2060ice", "POST", "/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("format char split identity: %+v", got)
	}
	got = Analyze([]models.Exchange{
		ex("alice", "PO\u2060ST", "/api/documents/123/follow", 201, "", ""),
	})
	if len(got) != 1 || got[0].Kind != "follow" {
		t.Fatalf("format char split method: %+v", got)
	}
	// A format-spliced grant word stays a lookalike route
	// (wave 56): it fabricates no grant.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/fol\u2060low", 201, "", ""),
	})
	if len(got) != 0 {
		t.Fatalf("format-spliced grant word fabricated: %+v", got)
	}
}

func TestLaneSOrdinaryWordsAreNotSecrets(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("asian-user", "POST", "/api/asia/documents/123/follow", 201, "", ""),
	})
	if len(got) != 1 || got[0].IdentityLabel != "asian-user" ||
		got[0].Family != "/api/asia/documents/{id}/follow" {
		t.Fatalf("ordinary word redacted: %+v", got)
	}
	// A glued credential object ID still never prints.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"document_id": "xsk-live-abcdefgh12345678"}`, ""),
	})
	if len(got) != 1 || got[0].ObjectID != "{redacted}" ||
		strings.Contains(got[0].Detail(), "sk-live") {
		t.Fatalf("glued secret printed: %+v detail=%q", got, got[0].Detail())
	}
}

func TestLaneSRegrantHostlessSpelling(t *testing.T) {
	// Delivery under a fresh re-grant recorded without a
	// host is legitimate, exactly as with a matching host:
	// a host-less spelling contradicts no grant's host.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "http://lab/api/documents/123/unfollow", 200, "", ""),
		ex("alice", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("alice", "GET", "http://lab/api/documents/123", 200, "",
			`{"id": 123}`),
	})
	if len(got) != 2 || got[0].Verdict != VerdictRevokedCleanly ||
		got[0].DeliveryAfterRev {
		t.Fatalf("host-less re-grant fabricated outlives: %+v", got)
	}
}
