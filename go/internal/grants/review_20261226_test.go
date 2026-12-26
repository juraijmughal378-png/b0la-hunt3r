package grants

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: a math-bold method still creates, and
// a math-bold spelling of the identity is the same
// identity for revocation attribution (case stays exact,
// per the pinned rule).
func TestReviewDisguisedMethodAndIdentity(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "𝐏OST", "/api/documents/123/follow", 201, "", ""),
		ex("𝐚lice", "POST", "/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("disguised method/identity grant = %+v", got)
	}
	// Positive control: another identity's unfollow revokes nothing.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("bob", "POST", "/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated {
		t.Errorf("other identity revoked: %+v", got)
	}
}

// Review 2026-12-26: punycode/unicode and inet_aton
// loopback spellings of one host are one service, so a
// revocation there is attributed to the grant.
func TestReviewHostSpellingAttribution(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "http://münchen.lab/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "http://xn--mnchen-3ya.lab/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("punycode revocation not attributed: %+v", got)
	}
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "http://localhost/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "http://127.1/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("aton revocation not attributed: %+v", got)
	}
	// Positive control: a different host revokes nothing.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab.test/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "http://other.test/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated {
		t.Errorf("cross-host revocation attributed: %+v", got)
	}
}

// Review 2026-12-26: a hand-built Grant whose fields refute
// its verdict must not print the verdict's claim, and
// newer secret prefixes never print as label/object.
func TestReviewDetailRefutedClaimAndSecretPrefixes(t *testing.T) {
	g := Grant{IdentityLabel: "alice", Kind: "follow", ObjectID: "123",
		Verdict: VerdictOutlivesRevocation, RevokedIndex: -1}
	if d := g.Detail(); strings.Contains(d, "outlived") ||
		strings.Contains(d, "exchange -1") {
		t.Errorf("refuted outlives claim printed: %s", d)
	}
	secret := "whsec_" + strings.Repeat("0", 16)
	g = Grant{IdentityLabel: secret, Kind: "follow", ObjectID: secret,
		Verdict: VerdictUnvalidated, RevokedIndex: -1}
	if d := g.Detail(); strings.Contains(d, secret) {
		t.Errorf("secret label/object printed: %s", d)
	}
	// Positive control: a consistent grant still explains itself.
	g = Grant{IdentityLabel: "alice", Kind: "follow", ObjectID: "123",
		Verdict: VerdictOutlivesRevocation, RevokedIndex: 4,
		DeliveryAfterRev: true}
	if d := g.Detail(); !strings.Contains(d, "outlived") {
		t.Errorf("consistent claim suppressed: %s", d)
	}
}
