package chainleak

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were scalarString's rejects (float
// numbers, bools), templateOf's unparseable-URL branch,
// opaqueIDSegment's separator branch, and Analyze's
// refused/inconclusive verdicts.
func TestScalarStringRejects(t *testing.T) {
	fields, ok := parseBody(`{"userId": 1.5, "active": true, "orderId": 4242}`)
	if !ok {
		t.Fatalf("parseBody must succeed")
	}
	if _, present := fields["userId"]; present {
		t.Fatalf("float ID value must not be collected: %v", fields)
	}
	if _, present := fields["active"]; present {
		t.Fatalf("bool value must not be collected: %v", fields)
	}
	// "4242" passes strongValue (4+ digits); "42" would
	// not — the length gate, not scalarString, drops it.
	if vals, present := fields["orderId"]; !present || len(vals) != 1 || vals[0] != "4242" {
		t.Fatalf("integer ID value = %v", fields)
	}
	// A float-shaped integer string ("42.0") is rejected too.
	fields, _ = parseBody(`{"orderId": 42.0}`)
	if _, present := fields["orderId"]; present {
		t.Fatalf("42.0 must not be collected: %v", fields)
	}
}

func TestTemplateOfUnparseableAndOpaque(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable URL = %q, want /", got)
	}
	// A separator-bearing ID segment (letters+digits)
	// collapses to {id}: printing it verbatim would leak
	// the identifier value (hardening finding 2026-12-15;
	// this assertion previously encoded the leak).
	got := templateOf("https://api.example.test/v1/posts/abc123-def456")
	if !strings.Contains(got, "{id}") {
		t.Fatalf("separator ID segment must collapse: %q", got)
	}
	// An opaque ID segment (8+ chars, letters+digits,
	// no separators) does collapse.
	got = templateOf("https://api.example.test/v1/posts/a1b2c3d4e5")
	if !strings.Contains(got, "{id}") {
		t.Fatalf("opaque segment must collapse: %q", got)
	}
	// A short segment does not.
	if !opaqueIDSegment("a1b2c3d4e5") || opaqueIDSegment("a1b2") {
		t.Fatalf("opaqueIDSegment length rule wrong")
	}
	if opaqueIDSegment("abcdefghi") {
		t.Fatalf("letters-only must not be opaque")
	}
	if opaqueIDSegment("123456789") {
		t.Fatalf("digits-only must not be opaque")
	}
}

func chainedFixture(useStatus int) []models.Exchange {
	return []models.Exchange{
		// alice's response discloses order 123456 to alice.
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/orders/123456", Status: 200,
			ResponseBody: `{"orderId": 123456, "total": 10}`},
		// bob reuses the value in a request body.
		{IdentityLabel: "bob", Method: "GET", URL: "https://api.example.test/v1/orders/123456", Status: useStatus,
			RequestBody: `{"orderId": 123456}`},
	}
}

func TestAnalyzeRefusedVerdict(t *testing.T) {
	entries := Analyze(chainedFixture(403))
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Verdict != VerdictRefused {
		t.Fatalf("verdict = %q, want %q", entries[0].Verdict, VerdictRefused)
	}
	if entries[0].Refused != 1 || entries[0].Served != 0 {
		t.Fatalf("entry = %+v", entries[0])
	}
}

func TestAnalyzeInconclusiveVerdict(t *testing.T) {
	// A 500 use is neither served nor refused.
	entries := Analyze(chainedFixture(500))
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q, want %q", entries[0].Verdict, VerdictInconclusive)
	}
}

func TestAnalyzeUseWithUnparseableURL(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/orders/123456", Status: 200,
			ResponseBody: `{"orderId": 123456}`},
		{IdentityLabel: "bob", Method: "GET", URL: "://bad url", Status: 200,
			RequestBody: `{"orderId": 123456}`},
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Template != "/" {
		t.Fatalf("template = %q, want / for unparseable URL", entries[0].Template)
	}
	if entries[0].Verdict != VerdictServed {
		t.Fatalf("verdict = %q", entries[0].Verdict)
	}
}

// Coverage hardening, 2026-12-11 extra session (round 2).
// The earlier round pinned scalarString through parseBody,
// but idFields only calls scalarString for id-shaped field
// names, so the default branch needed a direct call; the
// token-segment template branch and the sort's
// severity/template/identity/field tiebreaks were still open.
func TestScalarStringDirect(t *testing.T) {
	if _, ok := scalarString(true); ok {
		t.Fatalf("bool must not be a scalar ID")
	}
	if _, ok := scalarString(json.Number("1.5")); ok {
		t.Fatalf("float must not be a scalar ID")
	}
	if s, ok := scalarString(json.Number("123456")); !ok || s != "123456" {
		t.Fatalf("integer = %q, %v", s, ok)
	}
}

func TestTemplateOfTokenSegment(t *testing.T) {
	if got := templateOf("https://api.example.test/v1/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"); got != "/v1/{redacted}" {
		t.Fatalf("token segment template = %q", got)
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Disclosure of two fields to alice.
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456, "uuid":"`+aliceVehicle+`"}]`),
		// bob uses order_id on /z (served) and uuid on /a
		// (served): same verdict, template decides.
		ex("bob", "GET", "http://lab/z/orders/123456", 200, "", `{}`),
		ex("bob", "GET", "http://lab/a/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
		// carol uses order_id on /a too (served): same
		// verdict, different template from bob's uuid use.
		ex("carol", "GET", "http://lab/a/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	// All served (rank 0): template, then identity.
	if entries[0].Template != "/a/orders/{id}" || entries[0].UsingIdentity != "carol" {
		t.Fatalf("first = %+v", entries[0])
	}
	if entries[1].Template != "/a/vehicle/{id}/location" || entries[1].UsingIdentity != "bob" {
		t.Fatalf("second = %+v", entries[1])
	}
	if entries[2].Template != "/z/orders/{id}" {
		t.Fatalf("third = %+v", entries[2])
	}
	// Severity: a refused chain sorts after a served one.
	refused := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/orders/123456", 403, "", `{}`),
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[ {"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
	})
	if len(refused) != 2 || refused[0].Verdict != VerdictServed || refused[1].Verdict != VerdictRefused {
		t.Fatalf("severity order = %+v", refused)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were the sort's UsingIdentity
// and Field tiebreaks: same verdict and template,
// different using identities, and same verdict,
// template and identity, different source fields.
func TestAnalyzeSortIdentityAndFieldTiebreaks(t *testing.T) {
	secondVehicle := "11111111-2222-3333-4444-555555555555"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`","vehicle_id":"`+secondVehicle+`"}]`),
		// Bob uses both IDs on the same template.
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+secondVehicle+"/location", 200, "", `{}`),
		// Carol uses the first ID on the same template.
		ex("carol", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	// Same verdict, same template: identity first
	// (bob before carol), then field (uuid before
	// vehicle_id — alphabetical).
	if entries[0].UsingIdentity != "bob" || entries[0].Field != "uuid" {
		t.Fatalf("first = %+v", entries[0])
	}
	if entries[1].UsingIdentity != "bob" || entries[1].Field != "vehicle_id" {
		t.Fatalf("second = %+v", entries[1])
	}
	if entries[2].UsingIdentity != "carol" || entries[2].Field != "uuid" {
		t.Fatalf("third = %+v", entries[2])
	}
}
