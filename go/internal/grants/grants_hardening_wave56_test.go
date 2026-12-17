package grants

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 56 adversarial hardening: encoded spellings must
// neither fabricate grants nor miss the one decoding a
// server performs; lookalikes stay quiet.
func TestWave56EncodedSpellingsAndLookalikes(t *testing.T) {
	// One percent-decoding pass is real routing:
	// %66ollow is follow, %31%32%33 is object 123, and
	// matrix parameters (;jsessionid=...) are not route
	// structure and must not leak into the family.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/%31%32%33/%66ollow", 201, "", ""),
		ex("alice", "POST", "/api/documents/456;v=2/follow;jsessionid=abc123secret", 201, "", ""),
	})
	if len(got) != 2 || got[0].Kind != "follow" || got[0].ObjectID != "123" ||
		got[0].Family != "/api/documents/{id}/follow" {
		t.Fatalf("single-encoded grant = %+v", got)
	}
	if got[1].ObjectID != "456" || strings.Contains(got[1].Family+got[1].Endpoint, "jsessionid") ||
		strings.Contains(got[1].Family+got[1].Endpoint, "abc123secret") {
		t.Errorf("matrix-param grant leaks or misattributes: %+v", got[1])
	}
	// Encoded slashes are one segment, not fabricated
	// route structure; double-encoding, homoglyphs,
	// zero-width joiners, trailing space and backslash
	// routes are lookalikes a server would not route to
	// the grant endpoint, so they stay quiet.
	quiet := []models.Exchange{
		ex("alice", "POST", "/api/documents%2F123%2Ffollow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/%2566ollow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/ｆollow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/fol%200blow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/follow%20", 201, "", ""),
		ex("alice", "POST", `/api\documents\123\follow`, 201, "", ""),
		ex("alice", "POST", "/api/documents/123/follow.json", 201, "", ""),
	}
	for _, in := range quiet {
		if g := Analyze([]models.Exchange{in}); len(g) != 0 {
			t.Errorf("%s: lookalike fabricated a grant %+v", in.URL, g)
		}
	}
	// Body actions tolerate padding and key case (the
	// JSON spelling a framework would bind), for both
	// creation and revocation.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/notifications", 201, `{"Action": " Follow ", "document_id": 123}`, ""),
		ex("alice", "POST", "/api/documents/456/follow", 201, `{"action": " unfollow\t"}`, ""),
	})
	if len(got) != 1 || got[0].Kind != "follow" || got[0].ObjectID != "123" {
		t.Errorf("padded/cased body action = %+v, want one follow on 123", got)
	}
}

func TestWave56IdentityMethodPaddingAndInjection(t *testing.T) {
	// Padded spellings of one identity/method aggregate
	// across the lifetime; the rendered label/endpoint
	// are the normalised forms.
	got := Analyze([]models.Exchange{
		ex(" alice ", " post\n", "/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("\talice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation ||
		got[0].IdentityLabel != "alice" || got[0].Endpoint != "POST /api/documents/{id}/follow" {
		t.Fatalf("padded identity/method lifetime = %+v", got)
	}
	// A label carrying a fake second line is a different
	// identity from "alice" and can never inject lines
	// into Detail or the rendered grant.
	got = Analyze([]models.Exchange{
		ex("alice\nFAKE grant outlived", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated {
		t.Fatalf("injected-label grant aggregated with alice: %+v", got)
	}
	rendered := fmt.Sprintf("%+v %s", got[0], got[0].Detail())
	if strings.ContainsAny(got[0].IdentityLabel, "\n\r") || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("label/detail carries a newline: %q / %q", got[0].IdentityLabel, got[0].Detail())
	}
	_ = rendered
	// Blank identities are unknown, not one shared
	// person: their traffic must not fabricate a
	// revocation-plus-delivery lifetime.
	got = Analyze([]models.Exchange{
		ex("", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("  ", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated || got[0].RevokedIndex != -1 {
		t.Errorf("blank-identity lifetime fabricated: %+v", got)
	}
	// Control-bearing path segments and secret-shaped
	// object IDs are tracked but never printed; an ID
	// candidate carrying whitespace is not an ID at all.
	secret := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/foo%0AFAKE/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "/api/follow", 201, `{"document_id": "`+secret+`"}`, ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"document_id": "`+secret+`"}`, ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": "`+secret+`"}]}`),
		ex("alice", "POST", "/api/follow", 201, `{"id": "9\nFAKE", "document_id": 123}`, ""),
	})
	if len(got) != 3 {
		t.Fatalf("want 3 grants, got %+v", got)
	}
	if strings.ContainsAny(got[0].Family+got[0].Endpoint, "\n\r\x1b") ||
		strings.Contains(got[0].Family, "FAKE") {
		t.Errorf("family carries injected segment: %q", got[0].Family)
	}
	if got[1].Verdict != VerdictOutlivesRevocation {
		t.Errorf("secret-ID grant not tracked: %+v", got[1])
	}
	if rendered := fmt.Sprintf("%+v %s", got[1], got[1].Detail()); strings.Contains(rendered, secret) ||
		strings.Contains(rendered, "signaturepart") {
		t.Errorf("secret object ID printed: %s", rendered)
	}
	if got[2].ObjectID != "123" {
		t.Errorf("whitespace ID candidate attributed: %+v", got[2])
	}
	// An email-shaped label aggregates exactly but is
	// never printed, and two such labels do not merge
	// just because both render redacted.
	got = Analyze([]models.Exchange{
		ex("alice@example.test", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("bob@example.test", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("alice@example.test", "POST", "/api/documents/123/unfollow", 200, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly ||
		strings.Contains(fmt.Sprintf("%+v %s", got[0], got[0].Detail()), "example.test") {
		t.Errorf("email label handling = %+v", got)
	}
	// An over-long label is bounded in output.
	got = Analyze([]models.Exchange{
		ex(strings.Repeat("a", 5000), "POST", "/api/documents/123/follow", 201, "", ""),
	})
	if len(got) != 1 || len(got[0].IdentityLabel) > 160 || strings.Contains(got[0].Detail(), strings.Repeat("a", 200)) {
		t.Errorf("over-long identity not bounded: %d chars", len(got[0].IdentityLabel))
	}
}

func TestWave56CrossHostAndAmbiguousRevocation(t *testing.T) {
	create := ex("alice", "POST", "https://api.example.test/api/documents/123/follow", 201, "", "")
	// Revocation, delivery and re-checks on another host
	// (or another port) are another service's traffic:
	// they must not fabricate this grant's lifetime.
	cases := []struct {
		name    string
		seq     []models.Exchange
		verdict string
	}{
		{"unfollow other host", []models.Exchange{create,
			ex("alice", "POST", "https://other.example.test/api/documents/123/unfollow", 200, "", ""),
			ex("alice", "GET", "https://api.example.test/api/digest", 200, "", `{"document_id": 123}`),
		}, VerdictUnvalidated},
		{"delivery other host", []models.Exchange{create,
			ex("alice", "POST", "https://api.example.test/api/documents/123/unfollow", 200, "", ""),
			ex("alice", "GET", "https://other.example.test/api/digest", 200, "", `{"document_id": 123}`),
		}, VerdictRevokedCleanly},
		{"recheck other host", []models.Exchange{create,
			ex("alice", "GET", "https://other.example.test/api/documents/123", 403, "", ""),
		}, VerdictUnvalidated},
		{"unfollow other port", []models.Exchange{create,
			ex("alice", "POST", "https://api.example.test:8443/api/documents/123/unfollow", 200, "", ""),
		}, VerdictUnvalidated},
		// Host case, a trailing dot and the scheme's
		// default port are the same host; a relative URL
		// carries no host to contradict the grant's.
		{"same host spellings", []models.Exchange{
			ex("alice", "POST", "https://API.Example.Test:443/api/documents/123/follow", 201, "", ""),
			ex("alice", "POST", "https://api.example.test./api/documents/123/unfollow", 200, "", ""),
			ex("alice", "GET", "/api/digest", 200, "", `{"document_id": 123}`),
		}, VerdictOutlivesRevocation},
	}
	for _, tc := range cases {
		if got := Analyze(tc.seq); len(got) != 1 || got[0].Verdict != tc.verdict {
			t.Errorf("%s: got %+v, want %q", tc.name, got, tc.verdict)
		}
	}
	// One subscription-record DELETE names no object, so
	// it can revoke at most one of several same-kind
	// grants (the earliest) — never all of them at once.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "/api/documents/456/follow", 201, "", ""),
		ex("alice", "DELETE", "/api/follows/999", 200, "", ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}, {"document_id": 456}]}`),
	})
	if len(got) != 2 || got[0].Verdict != VerdictOutlivesRevocation ||
		got[1].Verdict != VerdictUnvalidated || got[1].RevokedIndex != -1 {
		t.Errorf("one ambiguous DELETE revoked multiple grants: %+v", got)
	}
	// A second ambiguous DELETE claims the second grant;
	// userinfo never enters the family or the host key.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "https://user:secretpw@api.example.test/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "https://api.example.test/api/documents/456/follow", 201, "", ""),
		ex("alice", "DELETE", "https://api.example.test/api/follows/998", 200, "", ""),
		ex("alice", "DELETE", "https://other.example.test/api/follows/999", 200, "", ""),
		ex("alice", "DELETE", "https://api.example.test/api/follows/997", 200, "", ""),
	})
	if len(got) != 2 || got[0].Verdict != VerdictRevokedCleanly ||
		got[1].Verdict != VerdictRevokedCleanly ||
		strings.Contains(got[0].Family+got[0].Endpoint, "secretpw") {
		t.Errorf("second ambiguous DELETE / userinfo = %+v", got)
	}
	// Reversed input is a different chronology, not the
	// same verdicts: delivery before revocation is
	// clean, and repeated runs are identical.
	seq := []models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"document_id": 123}`),
	}
	rev := []models.Exchange{seq[2], seq[1], seq[0]}
	if got := Analyze(rev); len(got) != 1 || got[0].CreatedIndex != 2 ||
		got[0].Verdict != VerdictUnvalidated {
		t.Errorf("reversed chronology = %+v", got)
	}
	if a, b := Analyze(seq), Analyze(seq); !reflect.DeepEqual(a, b) {
		t.Errorf("not deterministic:\n%+v\n%+v", a, b)
	}
}

func TestWave56DeliveryFabricationAndAttribution(t *testing.T) {
	create := ex("alice", "POST", "/api/documents/123/follow", 201, "", "")
	revoke := ex("alice", "POST", "/api/documents/123/unfollow", 200, "", "")
	// An id field quoted inside a string value is prose,
	// not delivery; an escaped JSON key is a real field.
	got := Analyze([]models.Exchange{create, revoke,
		ex("alice", "GET", "/api/digest", 200, "", `error log: "document_id": 123 was deleted`)})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("string-embedded id field fabricated delivery: %+v", got)
	}
	got = Analyze([]models.Exchange{create, revoke,
		ex("alice", "GET", "/api/digest", 200, "", `{"document\u005fid": 123}`)})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Errorf("escaped-key id field missed: %+v", got)
	}
	// A long ID glued inside a longer token is a
	// different identifier, not delivery of this object.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201, `{"document_id": "abc12345"}`, ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"document_id": "abc12345"}`, ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"title": "xabc12345y"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Errorf("embedded long ID fabricated delivery: %+v", got)
	}
	// Hex IDs aggregate across case: an uppercase UUID
	// creation, lowercase revocation and delivery are
	// one object.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/550E8400-E29B-41D4-A716-446655440000/follow", 201, "", ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"document_id": "550e8400-e29b-41d4-a716-446655440000"}`, ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"document_id": "550e8400-e29b-41d4-a716-446655440000"}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Errorf("UUID case split the lifetime: %+v", got)
	}
	// Principal IDs in the body (the caller/recipient)
	// do not outrank the granted object, but a lone
	// user_id is still the followed user.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201, `{"user_id": 7, "document_id": 123}`, ""),
		ex("alice", "POST", "/api/share", 201, `{"recipient_id": 7, "document_id": 456}`, ""),
		ex("alice", "POST", "/api/follow", 201, `{"user_id": 789}`, ""),
	})
	if len(got) != 3 || got[0].ObjectID != "123" || got[1].ObjectID != "456" ||
		got[2].ObjectID != "789" {
		t.Errorf("principal ID misattributed as object: %+v", got)
	}
	// A principal ID coinciding with the object does not
	// revoke it when the request names another object;
	// a lone user_id does revoke a follow of that user.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, "", ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"user_id": 123, "document_id": 999}`, ""),
		ex("alice", "POST", "/api/follow", 201, `{"user_id": 789}`, ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"user_id": 789}`, ""),
	})
	if len(got) != 2 || got[0].Verdict != VerdictUnvalidated ||
		got[1].Verdict != VerdictRevokedCleanly {
		t.Errorf("principal-ID revocation matching = %+v", got)
	}
}

func TestWave56HugeMalformedBounded(t *testing.T) {
	// Many duplicate grants over many large responses:
	// per-pair body rescans/regex compiles would be
	// quadratic in body size; precomputed per-exchange
	// delivery data keeps it bounded.
	pad := strings.Repeat("x", 32<<10)
	seq := make([]models.Exchange, 0, 402)
	for i := 0; i < 200; i++ {
		seq = append(seq, ex("alice", "POST", "/api/documents/123/follow", 201, "", ""))
	}
	seq = append(seq, ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""))
	for i := 0; i < 200; i++ {
		seq = append(seq, ex("alice", "GET", "/api/digest", 200, "",
			`{"pad": "`+pad+`", "document_id": 123}`))
	}
	start := time.Now()
	got := Analyze(seq)
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Errorf("200 grants x 200 large responses took %v", elapsed)
	}
	if len(got) != 200 {
		t.Fatalf("want 200 grants, got %d", len(got))
	}
	for _, g := range got {
		if g.Verdict != VerdictOutlivesRevocation {
			t.Fatalf("duplicate grant verdict = %+v", g)
		}
	}
	// Huge segments/IDs and deep/malformed bodies:
	// bounded output, no panic, no verbatim echo.
	hugeID := strings.Repeat("9", 5000)
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/"+strings.Repeat("a", 5000)+"/documents/123/follow", 201,
			strings.Repeat("[", 5000), ""),
		ex("alice", "POST", "/api/documents/"+hugeID+"/follow", 201, "", ""),
		ex("alice", "POST", "/api/documents/"+hugeID+"/unfollow", 200, "", ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"document_id": "`+hugeID+`"}`),
		ex("alice", "POST", "://bad url", 201, `{bad`, `{bad`),
		ex("alice", "POST", "", 201, "", ""),
	})
	if len(got) != 2 {
		t.Fatalf("huge/malformed grants = %+v", got)
	}
	if len(got[0].Family) > 600 || len(got[0].Endpoint) > 620 {
		t.Errorf("family/endpoint unbounded: %d/%d chars", len(got[0].Family), len(got[0].Endpoint))
	}
	if got[1].Verdict != VerdictOutlivesRevocation || len(got[1].ObjectID) > 64 ||
		strings.Contains(got[1].Detail(), hugeID) {
		t.Errorf("huge ID not tracked-and-bounded: verdict %q object %d chars",
			got[1].Verdict, len(got[1].ObjectID))
	}
	// A path with very many segments renders bounded.
	many := "/api" + strings.Repeat("/seg", 5000) + "/documents/123/follow"
	got = Analyze([]models.Exchange{ex("alice", "POST", many, 201, "", "")})
	if len(got) != 1 || len(got[0].Family) > 600 {
		t.Errorf("many-segment family unbounded: %d chars", len(got[0].Family))
	}
}
