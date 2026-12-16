package oracle

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Adversarial hardening tests for ExtractPrivateValues
// (2026-12-16 FP-killer wave). Extraction feeds the
// only other path besides a canary that can CONFIRM, so
// every case here is a way a shared, reflected, or
// placeholder value could become a false CONFIRMED —
// or a cap that must fail as a miss, never a crash.

func pvValues(got []PrivateValue) map[string]string {
	out := map[string]string{}
	for _, pv := range got {
		out[pv.Value] = pv.Field
	}
	return out
}

func TestExtractPrivateValuesNestedAndDuplicates(t *testing.T) {
	body := `{"user":{"profile":{"contacts":[{"email":"alice@lab.local"},
		{"email":"alice@lab.local"},{"phone":"+92-300-1234567"}],
		"backup_emails":["alice@lab.local","alice-backup@lab.local"]}},
		"history":[[[{"owner_email":"alice@lab.local"}]]]}`
	got := ExtractPrivateValues(body)
	vals := pvValues(got)
	if len(got) != 3 {
		t.Fatalf("want 3 deduplicated values, got %+v", got)
	}
	for _, want := range []string{"alice@lab.local", "+92-300-1234567", "alice-backup@lab.local"} {
		if _, ok := vals[want]; !ok {
			t.Errorf("missing %q in %+v", want, got)
		}
	}
	// Top-level array body, array inheriting a sensitive
	// field name.
	got = ExtractPrivateValues(`[{"email":"a1@lab.local"},{"email":"b2@lab.local"}]`)
	if len(got) != 2 {
		t.Fatalf("top-level array: want 2, got %+v", got)
	}
	got = ExtractPrivateValues(`{"phone":["+92-300-1111111","+92-300-2222222"]}`)
	if len(got) != 2 {
		t.Fatalf("array under sensitive field: want 2, got %+v", got)
	}
	// Deterministic: same body, same order, every run.
	a := ExtractPrivateValues(body)
	b := ExtractPrivateValues(body)
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("extraction not deterministic: %+v vs %+v", a, b)
	}
}

func TestExtractPrivateValuesCaps(t *testing.T) {
	// Count cap: 200 distinct emails -> exactly
	// MaxPrivateValues, first in deterministic order.
	var sb strings.Builder
	sb.WriteString(`{"contacts":[`)
	for i := 0; i < 200; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"email":"user%03d@lab.local"}`, i)
	}
	sb.WriteString(`]}`)
	got := ExtractPrivateValues(sb.String())
	if len(got) != MaxPrivateValues {
		t.Fatalf("count cap: want %d, got %d", MaxPrivateValues, len(got))
	}
	if got[0].Value != "user000@lab.local" {
		t.Fatalf("count cap order: first = %q", got[0].Value)
	}

	// Body-size cap: over-cap body yields nothing (a
	// miss), even with a valid email inside.
	big := `{"email":"alice@lab.local","pad":"` +
		strings.Repeat("x", MaxExtractBodyBytes) + `"}`
	if got := ExtractPrivateValues(big); got != nil {
		t.Fatalf("over-cap body must yield nil, got %d values", len(got))
	}
	// Just under the cap still extracts.
	under := `{"email":"alice@lab.local","pad":"` +
		strings.Repeat("x", MaxExtractBodyBytes-1024) + `"}`
	if got := ExtractPrivateValues(under); len(got) != 1 {
		t.Fatalf("under-cap body: want 1, got %+v", got)
	}

	// Over-long single value is rejected; a value at the
	// cap is kept.
	long := strings.Repeat("a", MaxPrivateValueLen-9) + "@lab.local"
	if got := ExtractPrivateValues(`{"email":"` + long + `"}`); len(got) != 0 {
		t.Fatalf("over-long value must be rejected: %+v", got)
	}
	atCap := strings.Repeat("a", MaxPrivateValueLen-9) + "@lab.loca"
	if len(atCap) != MaxPrivateValueLen {
		t.Fatalf("test setup: atCap len %d", len(atCap))
	}
	if got := ExtractPrivateValues(`{"email":"` + atCap + `"}`); len(got) != 1 {
		t.Fatalf("value at cap must be kept: %+v", got)
	}

	// Pathological nesting: depth cap stops the walk
	// without a stack blow-up; the buried email beyond
	// the cap is a miss, a shallow one still extracts.
	deep := strings.Repeat(`{"a":`, 500) +
		`{"email":"deep@lab.local"}` + strings.Repeat(`}`, 500)
	if got := ExtractPrivateValues(deep); len(got) != 0 {
		t.Fatalf("email beyond depth cap must be missed, got %+v", got)
	}
	shallow := strings.Repeat(`{"a":`, 10) +
		`{"email":"deep@lab.local"}` + strings.Repeat(`}`, 10)
	if got := ExtractPrivateValues(shallow); len(got) != 1 {
		t.Fatalf("shallow nested email must extract, got %+v", got)
	}
	// Huge flat array of junk: node budget bounds the
	// walk, no hang, no values.
	junk := `{"items":[` + strings.Repeat(`"x",`, 200000) + `"x"]}`
	if got := ExtractPrivateValues(junk); len(got) != 0 {
		t.Fatalf("junk array must yield nothing, got %+v", got)
	}
}

func TestExtractPrivateValuesFieldVariants(t *testing.T) {
	extract := map[string]string{
		"owner_email":     "alice@lab.local",
		"ownerEmail":      "alice@lab.local",
		"primaryEmail":    "alice@lab.local",
		"contact_email":   "alice@lab.local",
		"emailAddress":    "alice@lab.local",
		"phoneNumber":     "+92-300-1234567",
		"contactPhone":    "+92-300-1234567",
		"mobile_number":   "+92-300-1234567",
		"home_address":    "House 12, Street 4, Muzaffarabad",
		"billingAddress":  "House 12, Street 4, Muzaffarabad",
		"owner_full_name": "Alice Example Khan",
		"passport_number": "AB1234567",
		"account_number":  "PK36MEZN000123456789",
		"date_of_birth":   "1999-04-17",
		"vehicle_vin":     "1HGCM82633A004352",
		"user_latitude":   "37.406769",
		"geo_longitude":   "-94.705528",
	}
	for field, value := range extract {
		body := fmt.Sprintf(`{%q:%q}`, field, value)
		if got := ExtractPrivateValues(body); len(got) != 1 || got[0].Value != value {
			t.Errorf("field %q value %q: want extracted, got %+v", field, value, got)
		}
	}
	// Metadata-about-a-value fields and generic fields
	// must not extract: their values are shared content.
	reject := map[string]string{
		"email_domain":       "lab.local",
		"email_verified":     "verified-yes",
		"phone_type":         "mobile-device",
		"phone_country_code": "+92-country",
		"email_provider":     "lab-mail-host",
		"name":               "Alice Example Khan",
		"status":             "delivered-ok",
		"type":               "premium-user",
		"city":               "Muzaffarabad",
		"platform":           "37.406769",
		"latency_ms":         "123456789",
		"note":               "call me maybe later",
	}
	for field, value := range reject {
		body := fmt.Sprintf(`{%q:%q}`, field, value)
		if got := ExtractPrivateValues(body); len(got) != 0 {
			t.Errorf("field %q value %q: must not extract, got %+v", field, value, got)
		}
	}
}

func TestExtractPrivateValuesNumericCoordinates(t *testing.T) {
	// Numeric lat/lng (many APIs serialise coordinates
	// as JSON numbers, crAPI as strings): extracted as
	// the raw literal so it substring-matches the same
	// serialisation in the replayed body.
	got := ExtractPrivateValues(
		`{"vehicleLocation":{"latitude":37.406769,"longitude":-94.705528}}`)
	vals := pvValues(got)
	if _, ok := vals["37.406769"]; !ok {
		t.Errorf("numeric latitude not extracted: %+v", got)
	}
	if _, ok := vals["-94.705528"]; !ok {
		t.Errorf("numeric longitude not extracted: %+v", got)
	}
	// And it confirms through the judge.
	d := Judge(Input{
		OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: got,
		Replay:        result(200, `{"latitude":37.406769,"longitude":-94.705528}`),
	})
	if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Fatalf("numeric coordinate must confirm: %+v", d)
	}

	reject := []string{
		`{"latitude":37.41}`,           // too coarse / short
		`{"latitude":37.4067}`,         // 4 fractional digits
		`{"latitude":0.000000}`,        // zero placeholder
		`{"latitude":91.406769}`,       // out of lat range
		`{"longitude":-181.705528}`,    // out of lng range
		`{"latitude":37}`,              // integer
		`{"latitude":3.7406769e1}`,     // exponent form
		`{"phone":923001234567}`,       // numeric phone: never
		`{"account_number":123456789}`, // numeric account: never
		`{"id":123456789}`,             // numeric id: never
		`{"latitude":"37.4067"}`,       // string coord, coarse
		`{"latitude":"0.000000"}`,      // string coord, zero
		`{"latitude":"north-side"}`,    // string coord, not numeric
		`{"lng":"-94.7055"}`,           // string coord, 4 frac digits
	}
	for _, body := range reject {
		if got := ExtractPrivateValues(body); len(got) != 0 {
			t.Errorf("body %s: must not extract, got %+v", body, got)
		}
	}
	// Boundary: exactly five fractional digits extracts.
	if got := ExtractPrivateValues(`{"latitude":37.40677}`); len(got) != 1 {
		t.Errorf("5-fractional-digit latitude must extract, got %+v", got)
	}
}

func TestExtractPrivateValuesFreeTextAndUnicode(t *testing.T) {
	// Email embedded in free text: not extracted, under
	// a free-text field or a sensitive one — only a
	// whole-value email counts on shape alone. (Under
	// "email" the whole sentence would be the value;
	// a sentence is not an email address.)
	for _, body := range []string{
		`{"note":"contact alice@lab.local for details"}`,
		`{"description":"alice@lab.local"}`,
	} {
		got := ExtractPrivateValues(body)
		// "description" with a whole-value email DOES
		// extract on shape; the free-text ones must not.
		if strings.Contains(body, "note") && len(got) != 0 {
			t.Errorf("free-text email must not extract: %s -> %+v", body, got)
		}
		if strings.Contains(body, "description") && len(got) != 1 {
			t.Errorf("whole-value email must extract: %s -> %+v", body, got)
		}
	}
	// Surrounding whitespace is trimmed before the
	// shape check and the stored value.
	got := ExtractPrivateValues(`{"contact":"  alice@lab.local  "}`)
	if len(got) != 1 || got[0].Value != "alice@lab.local" {
		t.Fatalf("padded email must extract trimmed, got %+v", got)
	}
	// Unicode values extract byte-exact and confirm.
	got = ExtractPrivateValues(`{"fullName":"José García Ñoño","address":"Straße 12, München"}`)
	if len(got) != 2 {
		t.Fatalf("unicode values must extract, got %+v", got)
	}
	d := Judge(Input{
		OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: got,
		Replay:        result(200, `{"fullName":"José García Ñoño"}`),
	})
	if d.Verdict != Confirmed {
		t.Fatalf("unicode private value must confirm: %+v", d)
	}
	// Unicode in a sensitive field that is not
	// email-shaped still extracts via the field name.
	got = ExtractPrivateValues(`{"email":"josé@lab.local"}`)
	if len(got) != 1 {
		t.Fatalf("unicode email under email field must extract, got %+v", got)
	}
}

func TestExtractPrivateValuesRequestExclusion(t *testing.T) {
	body := `{"email":"alice@lab.local","phone":"+92-300-1234567"}`
	// Value as substring of the request URL.
	if got := ExtractPrivateValues(body,
		"https://x.test/users/alice@lab.local/profile"); len(got) != 1 ||
		got[0].Field != "phone" {
		t.Fatalf("URL-substring value must be excluded, got %+v", got)
	}
	// URL-encoded form in the request still excludes:
	// reflection after decoding could explain a match.
	if got := ExtractPrivateValues(body,
		"https://x.test/?e=alice%40lab.local"); len(got) != 1 {
		t.Fatalf("URL-encoded reflected value must be excluded, got %+v", got)
	}
	// Case-variant in the request excludes (servers may
	// normalise case when reflecting).
	if got := ExtractPrivateValues(body,
		"https://x.test/?e=ALICE@LAB.LOCAL"); len(got) != 1 {
		t.Fatalf("case-variant reflected value must be excluded, got %+v", got)
	}
	// Value in the request body excludes.
	if got := ExtractPrivateValues(body, "https://x.test/",
		`{"phone":"+92-300-1234567"}`); len(got) != 1 {
		t.Fatalf("request-body value must be excluded, got %+v", got)
	}
	// Unrelated request strings exclude nothing.
	if got := ExtractPrivateValues(body,
		"https://x.test/vehicles/8275131e/location"); len(got) != 2 {
		t.Fatalf("unrelated URL must exclude nothing, got %+v", got)
	}
}

func TestExtractPrivateValuesPlaceholdersAndMarkers(t *testing.T) {
	for _, body := range []string{
		`{"phone":"00000000"}`,
		`{"phone":"12345678"}`,
		`{"phone":"87654321"}`,
		`{"fullName":"aaaaaaaa"}`,
		`{"address":"--------"}`,
	} {
		if got := ExtractPrivateValues(body); len(got) != 0 {
			t.Errorf("placeholder must not extract: %s -> %+v", body, got)
		}
	}
	// A real-looking value near a placeholder pattern
	// still extracts.
	if got := ExtractPrivateValues(`{"phone":"03001234567"}`); len(got) != 1 {
		t.Fatalf("real phone must extract, got %+v", got)
	}
	// A value containing a canary marker is left to the
	// canary path (registry owner check); extracting it
	// as a private value would bypass that check.
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"email":"` + marker + `@lab.local","phone":"+92-300-1234567"}`
	got := ExtractPrivateValues(body)
	if len(got) != 1 || got[0].Field != "phone" {
		t.Fatalf("marker-bearing value must not extract as private, got %+v", got)
	}
}
