package chainleak

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 48 hardening. Contract under test: identifier values
// are never printed (names/shapes/counts only), benign
// placeholder shapes stay quiet, and spelling variants of
// the same identifier (case for hex IDs, leading zeros,
// padding) still match — without folding case-sensitive
// opaque IDs.

// A letters-only or separator-only ID value has no digit, so
// the opaque-segment rule does not fold it: the template
// must still never print the disclosed value it matched.
func TestWave48LettersOnlyIDNeverPrinted(t *testing.T) {
	for _, value := range []string{"qwertyuiop", "wallet-abcdef", "document_xyz"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/docs", 200, "", `{"doc_id":"`+value+`"}`),
			ex("bob", "GET", "http://lab/docs/"+value, 200, "", `{}`),
		})
		if len(entries) != 1 {
			t.Fatalf("value %q: entries = %+v, want one", value, entries)
		}
		if entries[0].Template != "/docs/{id}" {
			t.Errorf("value %q: template = %q, want /docs/{id}", value, entries[0].Template)
		}
		if strings.Contains(entries[0].Detail(), value) {
			t.Errorf("value %q leaked into detail %q", value, entries[0].Detail())
		}
	}
}

// Hex identifier spellings (UUID, ObjectId) are
// case-insensitive, numeric IDs tolerate leading zeros, and
// padded values match — but an opaque mixed-case ID is
// case-sensitive and must not fold.
func TestWave48CanonicalValueSpellings(t *testing.T) {
	upper := strings.ToUpper(aliceVehicle)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+upper+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Errorf("uppercase UUID disclosure, lowercase use: %+v, want one served", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"_id":"507F1F77BCF86CD799439011"}]`),
		ex("bob", "GET", "http://lab/orders/507f1f77bcf86cd799439011", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Errorf("uppercase ObjectId disclosure, lowercase use: %+v, want one", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/orders/0123456", 200, "", `{}`),
		ex("bob", "GET", "http://lab/export?order=%20123456%20", 200, "", `{}`),
	})
	// Two templates, so two entries — one use each.
	if len(entries) != 2 || entries[0].Uses != 1 || entries[1].Uses != 1 {
		t.Errorf("leading-zero / padded numeric uses: %+v, want two entries Uses=1 each", entries)
	}

	for _, field := range []string{"$id", "@id", "user.id", " user_id "} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/orders", 200, "", `{"`+field+`":123456}`),
			ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
		})
		if len(entries) != 1 {
			t.Errorf("id field spelling %q: %+v, want one", field, entries)
		}
	}

	// Case-sensitive opaque ID: a different case is a
	// different value and must stay quiet.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/wallets", 200, "", `{"walletId":"Wallet-ABCDEF-123"}`),
		ex("bob", "GET", "http://lab/wallets/wallet-abcdef-123", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("case-folded opaque ID chained: %+v, want none", entries)
	}
}

// Identity padding must not split aggregation or turn an
// identity's own use into a chain, and hostile identity /
// field names must not inject Detail lines or print a
// secret-shaped field prefix.
func TestWave48IdentityPaddingAndDetailInjection(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("  alice  ", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("padded own-identity use chained: %+v, want none", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex(" bob ", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 403, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 2 || entries[0].UsingIdentity != "bob" {
		t.Errorf("padded using identity must aggregate: %+v, want one entry Uses=2 bob", entries)
	}

	secretField := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4_id"
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/x", 200, "", `{"`+secretField+`":"document-xyz-99"}`),
		ex("bob\nFAKE ENTRY", "GET", "http://lab/x/document-xyz-99", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("hostile names: entries = %+v, want one", entries)
	}
	detail := entries[0].Detail()
	if strings.ContainsAny(detail, "\n\r") {
		t.Errorf("detail contains a line break (injection): %q", detail)
	}
	if strings.Contains(detail, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4") || strings.Contains(entries[0].Field, "a1b2c3d4") {
		t.Errorf("secret-shaped field prefix printed: field %q detail %q", entries[0].Field, detail)
	}

	// A field name carrying a newline / zero-width /
	// padding still counts as the id field it spells, and
	// renders clean.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/x", 200, "", "{\"evil\\nline_id\":\"document-xyz-99\"}"),
		ex("bob", "GET", "http://lab/x/document-xyz-99", 200, "", `{}`),
	})
	if len(entries) != 1 || strings.ContainsAny(entries[0].Detail(), "\n\r") {
		t.Errorf("newline field name: %+v, want one entry, single-line detail", entries)
	}
}

// Placeholder / sentinel values are shared by everyone and
// must never chain; a real value next to them still does.
func TestWave48PlaceholderValuesStayQuiet(t *testing.T) {
	for _, value := range []string{
		"00000000-0000-0000-0000-000000000000", // nil UUID
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"00000000", "aaaaaaaa", "12345678", "87654321",
		"abcdefgh", "undefined", "anonymous", "2026-12-17",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/x", 200, "", `{"id":"`+value+`"}`),
			ex("bob", "GET", "http://lab/x/"+value, 200, "", `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("placeholder %q chained: %+v, want none", value, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/x", 200, "", `{"id":"undefined-123"}`),
		ex("bob", "GET", "http://lab/x/undefined-123", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Errorf("real value resembling a placeholder: %+v, want one", entries)
	}
}

// Disclosures under array-valued id fields (including the
// plural ids/uuids spellings, array-only so the scalar
// isIDLike pin stands) and uses via form-encoded bodies,
// comma lists, bare query keys and extension/matrix
// suffixes are real channels.
func TestWave48ArrayDisclosureAndUseChannels(t *testing.T) {
	for _, body := range []string{
		`{"ids":[123456,789012]}`,
		`{"order_ids":[123456]}`,
		`{"id":[123456]}`,
		`{"orderIds":[123456]}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/orders", 200, "", body),
			ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
		})
		if len(entries) != 1 {
			t.Errorf("array disclosure %s: %+v, want one", body, entries)
		}
	}
	// Scalar under a plural name stays quiet (existing pin).
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `{"ids":123456}`),
		ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("scalar ids disclosure chained: %+v, want none", entries)
	}

	disclose := ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`)
	for _, use := range []models.Exchange{
		ex("bob", "POST", "http://lab/transfer", 200, "order_id=123456&amount=5", `{}`),
		ex("bob", "GET", "http://lab/export?ids=789012,123456", 200, "", `{}`),
		ex("bob", "GET", "http://lab/export?123456", 200, "", `{}`),
		ex("bob", "GET", "http://lab/orders/123456.json", 200, "", `{}`),
		ex("bob", "GET", "http://lab/orders/123456;jsessionid=abc12345secret", 200, "", `{}`),
	} {
		entries = Analyze([]models.Exchange{disclose, use})
		if len(entries) != 1 {
			t.Errorf("use %s body %q: %+v, want one", use.URL, use.RequestBody, entries)
			continue
		}
		if strings.Contains(entries[0].Template, "123456") || strings.Contains(entries[0].Template, "abc12345secret") {
			t.Errorf("use %s: value leaked into template %q", use.URL, entries[0].Template)
		}
	}
	// Parameter-name lookalikes: a disclosed word that is
	// merely a query/segment parameter name is not a use.
	for _, rawURL := range []string{
		"http://lab/export?username=alice",
		"http://lab/x/username=alice",
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/x", 200, "", `{"id":"username"}`),
			ex("bob", "GET", rawURL, 200, "", `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("parameter name in %s counted as use: %+v, want none", rawURL, entries)
		}
	}
	// Form lookalike: a non-id form field is not a use.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/check", 200, "", `{"id":"abcdefgh123"}`),
		ex("bob", "POST", "http://lab/check", 200, "valid=abcdefgh123", `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("non-id form field counted as use: %+v, want none", entries)
	}
}

// Template segments carrying embedded values (name=value,
// name:value, controls, huge or invalid-UTF-8 segments)
// fold instead of printing; loopback host spellings never
// reach the template and aggregate onto one entry.
func TestWave48TemplateEmbeddedValuesAndHosts(t *testing.T) {
	for rawURL, want := range map[string]string{
		"http://lab/reset/token=abc12345secret":   "/reset/{redacted}",
		"http://lab/reset/session:abc12345secret": "/reset/{redacted}",
		"http://lab/reset/%0Ainjected-line":       "/reset/{redacted}",
		"http://lab/reset/%ff%feinvalid":          "/reset/{redacted}",
		"http://lab/users/192.168.10.20":          "/users/{id}",
	} {
		if got := templateOf(rawURL); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", rawURL, got, want)
		}
	}
	huge := strings.Repeat("a", 5000)
	if got := templateOf("http://lab/x/" + huge); strings.Contains(got, huge) || len(got) > 64 {
		t.Errorf("huge segment printed verbatim: len(template)=%d", len(got))
	}

	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.0.0.1/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://localhost/orders/123456", 200, "", `{}`),
		ex("bob", "GET", "http://[::1]/orders/123456", 403, "", `{}`),
		ex("bob", "GET", "http://2130706433/orders/123456", 403, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 3 || entries[0].Template != "/orders/{id}" {
		t.Errorf("loopback spellings must aggregate host-free: %+v", entries)
	}
}

// Determinism where order must not matter, plus hostile
// sizes: reversed independent disclosures/uses give the
// identical output, and huge/invalid identity or field
// names render bounded and valid UTF-8.
func TestWave48DeterminismAndHostileSizes(t *testing.T) {
	second := "11111111-2222-3333-4444-555555555556"
	disclosures := []models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("carol", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("dave", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+second+`"}]`),
	}
	uses := []models.Exchange{
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		ex("bob", "GET", "http://lab/orders/123456", 403, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+second, 500, "", `{}`),
	}
	forward := Analyze(append(append([]models.Exchange{}, disclosures...), uses...))
	reversed := Analyze([]models.Exchange{
		disclosures[2], disclosures[1], disclosures[0],
		uses[2], uses[1], uses[0],
	})
	if len(forward) != 3 {
		t.Fatalf("forward entries = %+v, want 3", forward)
	}
	for i := range forward {
		if forward[i] != reversed[i] {
			t.Fatalf("reversed independent order differs at %d: %+v vs %+v", i, forward[i], reversed[i])
		}
	}

	hugeField := strings.Repeat("a", 100000) + "_id"
	entries := Analyze([]models.Exchange{
		ex(strings.Repeat("b", 100000), "GET", "http://lab/x", 200, "", `{"`+hugeField+`":"document-xyz-99"}`),
		ex("bob\xff\xfe", "GET", "http://lab/x/document-xyz-99", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("hostile sizes: entries = %d, want 1", len(entries))
	}
	detail := entries[0].Detail()
	if len(detail) > 512 || !utf8.ValidString(detail) {
		t.Errorf("detail unbounded or invalid UTF-8: len=%d valid=%v", len(detail), utf8.ValidString(detail))
	}
	if strings.Contains(detail, "document-xyz-99") {
		t.Errorf("value leaked into detail %q", detail)
	}

	// Empty identities: same unlabeled identity is not a
	// chain; an unlabeled user of alice's ID is, labelled.
	entries = Analyze([]models.Exchange{
		ex("", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex(" ", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Errorf("unlabeled own use chained: %+v, want none", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].UsingIdentity == "" {
		t.Errorf("unlabeled using identity: %+v, want one labelled entry", entries)
	}
}
