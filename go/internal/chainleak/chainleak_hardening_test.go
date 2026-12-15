package chainleak

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. These encode the package
// contract from chainleak.go's doc comment: disclosures come
// only from id-like fields (id / uuid / *Id / *_id) of an
// identity's own earlier 2xx responses; uses are path
// segments, query values or id-like request-body fields;
// identifier values themselves are never printed; verdicts
// follow served > inconclusive > refused. A failure here is
// a finding against chainleak.go, not a test bug.

// strongValue boundaries: strings need 8+ chars, numbers 4+
// digits, UUIDs and 24-hex ObjectIds always qualify.
func TestHardeningStrongValueBoundaries(t *testing.T) {
	cases := map[string]bool{
		"":                         false,
		"123":                      false, // 3 digits
		"1234":                     true,  // 4 digits
		"1234567":                  true,  // numeric: digit rule, not length
		"abcd123":                  false, // 7 chars
		"abcd1234":                 true,  // 8 chars
		aliceVehicle:               true,  // UUID
		"507f1f77bcf86cd799439011": true,  // 24-hex ObjectId
		"507f1f77bcf86cd79943901":  true,  // 23 chars: still 8+ string
	}
	for v, want := range cases {
		if got := strongValue(v); got != want {
			t.Errorf("strongValue(%q) = %v, want %v", v, got, want)
		}
	}
}

// A negative number with 4+ digits is still a number of 4+
// digits ("numbers of at least 4 digits"); the minus sign
// must not push it under the string-length gate.
func TestHardeningNegativeNumericIDIsStrong(t *testing.T) {
	if strongValue("-123") {
		t.Errorf("strongValue(%q) = true, want false (3 digits)", "-123")
	}
	if !strongValue("-123456") {
		t.Errorf("strongValue(%q) = false, want true (6 digits)", "-123456")
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"orderId":-123456}]`),
		ex("bob", "GET", "http://lab/orders/-123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Errorf("negative numeric ID chain = %+v, want one served entry", entries)
	}
}

// Id-like means id / uuid / *Id / *_id — an ordinary English
// word that merely ends in the letters "id" (valid, hybrid,
// android) is not an identifier field, and its value must
// not be treated as a disclosed identifier.
func TestHardeningIDLikeFieldNames(t *testing.T) {
	for _, field := range []string{"id", "ID", "Id", "uuid", "UUID", "userId", "user_id", "user-id", "userID", "vehicleUuid"} {
		if !isIDLike(field) {
			t.Errorf("isIDLike(%q) = false, want true", field)
		}
	}
	for _, field := range []string{"identity", "identifier", "ids", "uuids", "user_id_value", "name", "valid", "hybrid", "android", "grid", "paid"} {
		if isIDLike(field) {
			t.Errorf("isIDLike(%q) = true, want false", field)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/check", 200, "", `{"valid":"abcdefgh123"}`),
		ex("bob", "GET", "http://lab/check/abcdefgh123", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("value from non-id field \"valid\" chained: %+v, want no entries", entries)
	}
}

// The doc comment promises identifier values are never
// printed. That must hold for separator-bearing IDs used in
// the path too (hyphen/underscore/dot shapes are common ID
// formats), not only for UUID/opaque shapes.
func TestHardeningSeparatorIDNeverPrinted(t *testing.T) {
	for _, value := range []string{"wallet-abcdef-123", "wallet_abcdef_123", "wallet.abcdef.123"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/wallets", 200, "", `{"walletId":"`+value+`"}`),
			ex("bob", "GET", "http://lab/wallets/"+value, 200, "", `{}`),
		})
		if len(entries) != 1 {
			t.Errorf("value %q: entries = %+v, want one", value, entries)
			continue
		}
		if strings.Contains(entries[0].Template, value) {
			t.Errorf("value %q leaked into template %q", value, entries[0].Template)
		}
		if strings.Contains(entries[0].Detail(), value) {
			t.Errorf("value %q leaked into detail %q", value, entries[0].Detail())
		}
	}
}

// Output order must be deterministic. Two entries that tie
// on verdict, template, using identity and field but differ
// in source identity must still come out in a stable order
// on every run (map iteration must not leak through).
func TestHardeningSortDeterministicAcrossSources(t *testing.T) {
	secondVehicle := "11111111-2222-3333-4444-555555555555"
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("carol", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+secondVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+secondVehicle+"/location", 200, "", `{}`),
	}
	violations := 0
	for i := 0; i < 200; i++ {
		entries := Analyze(exchanges)
		if len(entries) != 2 {
			t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
		}
		if entries[0].SourceIdentity != "alice" || entries[1].SourceIdentity != "carol" {
			violations++
		}
	}
	if violations > 0 {
		t.Errorf("entry order flipped in %d/200 runs; want stable alice-before-carol", violations)
	}
}

// Status boundaries on both sides: disclosure only from
// 200–299; a use is served on 200–299, refused only on
// 401/403/404, inconclusive otherwise.
func TestHardeningStatusBoundaries(t *testing.T) {
	for status, want := range map[int]int{199: 0, 200: 1, 299: 1, 300: 0, 301: 0, 404: 0, 500: 0, 0: 0} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/vehicles", status, "", `[{"uuid":"`+aliceVehicle+`"}]`),
			ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		})
		if len(entries) != want {
			t.Errorf("disclosure status %d: entries = %d, want %d", status, len(entries), want)
		}
	}
	useVerdicts := map[int]string{
		200: VerdictServed, 201: VerdictServed, 204: VerdictServed, 299: VerdictServed,
		401: VerdictRefused, 403: VerdictRefused, 404: VerdictRefused,
		0: VerdictInconclusive, 301: VerdictInconclusive, 400: VerdictInconclusive,
		405: VerdictInconclusive, 409: VerdictInconclusive, 422: VerdictInconclusive,
		429: VerdictInconclusive, 500: VerdictInconclusive,
	}
	for status, want := range useVerdicts {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
			ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, status, "", `{}`),
		})
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Errorf("use status %d: entries = %+v, want verdict %q", status, entries, want)
		}
	}
}

// Recording order is the semantics: a use before any
// disclosure does not count; a use whose own 2xx response
// then discloses the value to the user counts once, and
// later uses are the user's own; the first source identity
// and first field are retained.
func TestHardeningOrderingSemantics(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 1 {
		t.Fatalf("use-before-disclosure: %+v, want one entry with Uses=1", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{"uuid":"`+aliceVehicle+`"}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 1 || entries[0].Served != 1 {
		t.Fatalf("same-exchange disclosure: %+v, want one entry Uses=1 Served=1", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("carol", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].SourceIdentity != "alice" {
		t.Fatalf("first source retained: %+v, want source alice", entries)
	}

	// Same value under two fields in one response: the
	// recorded field is deterministic regardless of JSON
	// key order.
	for _, body := range []string{
		`{"zzz_id":"` + aliceVehicle + `","aaa_id":"` + aliceVehicle + `"}`,
		`{"aaa_id":"` + aliceVehicle + `","zzz_id":"` + aliceVehicle + `"}`,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/vehicles", 200, "", body),
			ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		})
		if len(entries) != 1 || entries[0].Field != "aaa_id" {
			t.Fatalf("field choice for %s: %+v, want field aaa_id", body, entries)
		}
	}
}

// Use channels and encodings: percent-encoded path/query
// values and JSON unicode escapes still match the disclosed
// value; a value riding in the fragment, userinfo or host
// is not a use; a value in the discloser's own request URL
// is not a disclosure.
func TestHardeningUseChannelsAndEncoding(t *testing.T) {
	disclose := ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"document-xyz-99"}]`)

	entries := Analyze([]models.Exchange{
		disclose,
		ex("bob", "GET", "http://lab/export?doc=document%2Dxyz%2D99", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("percent-encoded query use: %+v, want one served", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/%32%30%39f5b8b-b06b-4434-8a64-2b7060612186", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Template != "/vehicle/{id}" {
		t.Fatalf("percent-encoded path use: %+v, want one entry /vehicle/{id}", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"document\u002dxyz-99"}]`),
		ex("bob", "GET", "http://lab/export?doc=document-xyz-99", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("unicode-escaped disclosure: %+v, want one entry", entries)
	}

	for _, rawURL := range []string{
		"http://lab/export#document-xyz-99",
		"http://document-xyz-99@lab/export",
		"http://document-xyz-99.lab/export",
	} {
		entries = Analyze([]models.Exchange{
			disclose,
			ex("bob", "GET", rawURL, 200, "", `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("value in %s counted as use: %+v, want none", rawURL, entries)
		}
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles?uuid="+aliceVehicle, 200, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("request-URL value counted as disclosure: %+v, want none", entries)
	}
}

// One exchange carrying the same value in path, query and
// body is one use; repeated uses aggregate across methods
// and query strings onto one template entry; a refused +
// inconclusive mix is inconclusive, not refused.
func TestHardeningAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "POST", "http://lab/vehicle/"+aliceVehicle+"?v="+aliceVehicle, 200, `{"uuid":"`+aliceVehicle+`"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 1 {
		t.Fatalf("same value three channels one exchange: %+v, want Uses=1", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/orders/123456?x=1", 403, "", `{}`),
		ex("bob", "DELETE", "http://lab/orders/123456?y=2", 404, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 2 || entries[0].Refused != 2 || entries[0].Verdict != VerdictRefused {
		t.Fatalf("aggregate across method/query: %+v, want Uses=2 Refused=2 refused", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/orders/123456", 403, "", `{}`),
		ex("bob", "GET", "http://lab/orders/123456", 500, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInconclusive || entries[0].Refused != 1 {
		t.Fatalf("refused+inconclusive mix: %+v, want inconclusive Refused=1", entries)
	}

	// Exact counts at volume.
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
	}
	for i := 0; i < 1000; i++ {
		status := 200
		if i%2 == 1 {
			status = 403
		}
		exchanges = append(exchanges, ex("bob", "GET", "http://lab/orders/123456", status, "", `{}`))
	}
	entries = Analyze(exchanges)
	if len(entries) != 1 || entries[0].Uses != 1000 || entries[0].Served != 500 || entries[0].Refused != 500 {
		t.Fatalf("volume aggregation: %+v, want Uses=1000 Served=500 Refused=500", entries)
	}
}

// Malformed and hostile bodies: trailing data invalidates
// the body, duplicate keys keep the last value, a top-level
// scalar discloses nothing, deep nesting is found at
// moderate depth and rejected (not crashed on) beyond the
// parser cap.
func TestHardeningMalformedAndNestedBodies(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `{"uuid":"`+aliceVehicle+`"} {}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("trailing-data body disclosed: %+v, want none", entries)
	}

	secondVehicle := "11111111-2222-3333-4444-555555555555"
	dup := `{"uuid":"` + secondVehicle + `","uuid":"` + aliceVehicle + `"}`
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", dup),
		ex("bob", "GET", "http://lab/vehicle/"+secondVehicle, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("overwritten duplicate value disclosed: %+v, want none", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", dup),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("last duplicate value: %+v, want one entry", entries)
	}

	for _, body := range []string{`123456`, `"123456"`, `true`, `null`, ``, `   `} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/x", 200, "", body),
			ex("bob", "GET", "http://lab/x/123456", 200, "", `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("scalar/empty body %q disclosed: %+v, want none", body, entries)
		}
	}

	deep := strings.Repeat(`{"a":`, 200) + `{"uuid":"` + aliceVehicle + `"}` + strings.Repeat("}", 200)
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/me", 200, "", deep),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("200-deep nested disclosure: %+v, want one entry", entries)
	}

	tooDeep := strings.Repeat("[", 2000) + `{"uuid":"` + aliceVehicle + `"}` + strings.Repeat("]", 2000)
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/me", 200, "", tooDeep),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("over-cap nesting disclosed: %+v, want none (and no crash)", entries)
	}
}

// Template shapes: query/fragment/host never appear, empty
// and root paths template to "/", duplicate/trailing
// slashes collapse, ObjectId and email-shaped segments do
// not print their value.
func TestHardeningTemplateShapes(t *testing.T) {
	cases := map[string]string{
		"http://lab":                  "/",
		"http://lab/":                 "/",
		"http://lab//orders//123456/": "/orders/{id}",
		"http://lab/orders/123456?x=secretvalue#frag": "/orders/{id}",
		"http://lab/orders/507f1f77bcf86cd799439011":  "/orders/{id}",
		"http://lab/users/alice-private@example.test": "/users/{redacted}",
		"/relative/orders/123456":                     "/relative/orders/{id}",
	}
	for rawURL, want := range cases {
		if got := templateOf(rawURL); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", rawURL, got, want)
		}
	}
}

// Analyze is pure: inputs are never mutated and repeated
// runs over the same recording give identical entries.
func TestHardeningInputNotMutated(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 404, "", `{}`),
	}
	before := make([]models.Exchange, len(exchanges))
	copy(before, exchanges)
	first := Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("Analyze mutated its input: %+v vs %+v", exchanges, before)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	if len(first) != 1 || strings.Contains(first[0].Detail(), aliceVehicle) {
		t.Fatalf("detail leak or wrong entry: %+v", first)
	}
}
