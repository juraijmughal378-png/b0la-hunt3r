package chainleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial hardening, 2026-12-19. Focus: identifier
// provenance false positives/negatives and value leakage.
// Display folding must never merge distinct identities,
// spelling variants of one identifier must still match,
// and no rendering may print the value in a variant form.

// normalizeLabel truncates and redacts for display. Those
// display forms are not identity keys: two distinct long
// or token-shaped labels that render alike are still two
// identities for provenance.
func TestHardening20261219IdentityDisplayFoldingDoesNotMergeProvenance(t *testing.T) {
	prefix := strings.Repeat("a", 64)
	entries := Analyze([]models.Exchange{
		ex(prefix+"alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex(prefix+"bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("distinct long identities merged by display truncation: %+v, want one served chain", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].SourceIdentity != "{redacted}" || entries[0].UsingIdentity != "{redacted}" {
		t.Fatalf("distinct token-shaped identities merged by display redaction: %+v, want one redacted chain", entries)
	}

	// Two distinct long using identities aggregate
	// separately even though their display forms match.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex(prefix+"bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
		ex(prefix+"carol", "GET", "http://lab/orders/123456", 403, "", `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("distinct long using identities aggregated together: %+v, want two entries", entries)
	}
	for _, entry := range entries {
		if entry.Uses != 1 {
			t.Fatalf("long-identity entry uses = %+v, want Uses=1 each", entries)
		}
	}

	// Case and fullwidth spellings of one operator label
	// are the same identity, so its own use is not a chain.
	for _, own := range []string{"Alice", "ALICE", "ａlice"} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
			ex(own, "GET", "http://lab/orders/123456", 200, "", `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("own identity spelling %q chained: %+v, want none", own, entries)
		}
	}
}

// Uppercase English words ending in ID/IDS are not
// identifier fields. A real camelCase boundary before the
// suffix (userID, vehicleUUID) still counts, as do the
// guid/uid spellings APIs actually return.
func TestHardening20261219UppercaseEnglishIDFieldsStayQuiet(t *testing.T) {
	for _, field := range []string{"VALID", "HYBRID", "ANDROID", "GRID", "PAID", "FLUID"} {
		if isIDLike(field) {
			t.Errorf("isIDLike(%q) = true, want false", field)
		}
	}
	for _, field := range []string{"GRIDS", "VALIDS"} {
		if isPluralIDLike(field) {
			t.Errorf("isPluralIDLike(%q) = true, want false", field)
		}
	}
	for _, field := range []string{
		"userID", "orderID", "vehicleUUID", "ORDER_ID",
		"guid", "GUID", "vehicleGuid", "vehicleGUID",
		"uid", "UID", "vehicleUid", "vehicleUID",
		"ｕser＿ｉｄ",
	} {
		if !isIDLike(field) {
			t.Errorf("isIDLike(%q) = false, want true", field)
		}
	}
	for _, field := range []string{"userIDs", "orderIDs", "vehicleUUIDs", "vehicleGUIDs"} {
		if !isPluralIDLike(field) {
			t.Errorf("isPluralIDLike(%q) = false, want true", field)
		}
	}

	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/check", 200, "", `{"VALID":"abcdefgh123","GRIDS":["document-xyz-99"]}`),
		ex("bob", "GET", "http://lab/check/abcdefgh123", 200, "", `{}`),
		ex("bob", "GET", "http://lab/check/document-xyz-99", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("uppercase lookalike fields disclosed identifiers: %+v, want none", entries)
	}
}

// Form-encoded bodies are a provenance channel on both
// sides: a form response discloses, and an explicit
// array form field (order_ids[]=) uses. A scalar plural
// form field stays quiet, mirroring the JSON pin.
func TestHardening20261219FormEncodedProvenance(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", "order_id=123456&status=ok"),
		ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Field != "order_id" {
		t.Fatalf("form-encoded disclosure: %+v, want one order_id chain", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "POST", "http://lab/export", 200, "order_ids[]=789012&order_ids[]=123456", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("array form-field use: %+v, want one served chain", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", "order_ids[]=123456"),
		ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Field != "order_ids" {
		t.Fatalf("array form-field disclosure: %+v, want one order_ids chain", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "POST", "http://lab/export", 200, "order_ids=123456", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("scalar plural form field counted as use: %+v, want none", entries)
	}
}

// Identifier spelling variants: an encoded slash is part
// of the segment value, wrappers are structural, and
// braced / urn: / unhyphenated UUIDs are the same UUID.
func TestHardening20261219EncodedAndWrappedIDUses(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"abc/def12345"}]`),
		ex("bob", "GET", "http://lab/docs/abc%2Fdef12345", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Template != "/docs/{id}" {
		t.Fatalf("encoded-slash identifier use: %+v, want one /docs/{id} chain", entries)
	}
	if strings.Contains(entries[0].Detail(), "abc") || strings.Contains(entries[0].Detail(), "def12345") {
		t.Fatalf("encoded-slash identifier leaked: %q", entries[0].Detail())
	}

	for _, rawURL := range []string{
		"http://lab/orders/(123456)",
		"http://lab/orders/{123456}",
		"http://lab/export?order=(123456)",
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
			ex("bob", "GET", rawURL, 200, "", `{}`),
		})
		if len(entries) != 1 {
			t.Errorf("wrapped identifier use %s: %+v, want one", rawURL, entries)
		}
	}

	compact := strings.ReplaceAll(aliceVehicle, "-", "")
	for _, disclosed := range []string{
		"{" + strings.ToUpper(aliceVehicle) + "}",
		"urn:uuid:" + strings.ToUpper(aliceVehicle),
		compact,
		"[" + aliceVehicle + "]",
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+disclosed+`"}]`),
			ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		})
		if len(entries) != 1 {
			t.Errorf("UUID spelling %q disclosure: %+v, want one", disclosed, entries)
		}
	}
}

// Relay-style GraphQL global IDs are base64("Type:value").
// Provenance must survive that encoding in both
// directions, while a global ID wrapping a weak or
// placeholder value stays under the strength gate.
func TestHardening20261219GraphQLGlobalIDProvenance(t *testing.T) {
	const globalOrder = "T3JkZXI6MTIzNDU2" // base64 "Order:123456"

	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "POST", "http://lab/graphql", 200, `{"id":"`+globalOrder+`"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("global-ID use of disclosed numeric ID: %+v, want one served", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"id":"`+globalOrder+`"}]`),
		ex("bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("numeric use of disclosed global ID: %+v, want one", entries)
	}
	if strings.Contains(entries[0].Detail(), globalOrder) || strings.Contains(entries[0].Detail(), "123456") {
		t.Fatalf("global ID leaked into detail: %q", entries[0].Detail())
	}

	for _, weak := range []string{
		"T3JkZXI6MTIz",         // Order:123
		"T3JkZXI6MDAwMDAwMDA=", // Order:00000000
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/orders", 200, "", `[{"id":"`+weak+`"}]`),
			ex("bob", "POST", "http://lab/graphql", 200, `{"id":"`+weak+`"}`, `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("weak global ID %q chained: %+v, want none", weak, entries)
		}
	}
}

// Extended-JSON and value wrappers still disclose the
// identifier they wrap.
func TestHardening20261219WrappedDisclosureValues(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"_id":{"$oid":"507f1f77bcf86cd799439011"}}]`),
		ex("bob", "GET", "http://lab/orders/507f1f77bcf86cd799439011", 200, "", `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("$oid disclosure: %+v, want one", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":{"value":123456}}]`),
		ex("bob", "POST", "http://lab/export", 200, `{"order_id":{"value":123456}}`, `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("value-wrapped disclosure/use: %+v, want one", entries)
	}
}

// The value must not print in a variant spelling either:
// case, leading zeros, percent-encoding, separator swaps,
// or inside a hand-built Entry rendered by Detail.
func TestHardening20261219ValueVariantsNeverPrint(t *testing.T) {
	upper := strings.ToUpper(aliceVehicle)
	entries := Analyze([]models.Exchange{
		ex(upper, "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].SourceIdentity != "{redacted}" {
		t.Fatalf("uppercase-UUID source identity: %+v, want one redacted source", entries)
	}
	if strings.Contains(strings.ToLower(entries[0].Detail()), aliceVehicle) {
		t.Fatalf("UUID variant leaked into detail: %q", entries[0].Detail())
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("0123456", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].UsingIdentity != "{redacted}" ||
		strings.Contains(entries[0].Detail(), "123456") {
		t.Fatalf("leading-zero using identity leaked: %+v detail %q", entries, entries[0].Detail())
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"document-xyz-99"}]`),
		ex("document%2Dxyz%2D99", "GET", "http://lab/docs/document-xyz-99", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].UsingIdentity != "{redacted}" ||
		strings.Contains(entries[0].Detail(), "document") {
		t.Fatalf("percent-encoded using identity leaked: %+v detail %q", entries, entries[0].Detail())
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"QWERTYUIOP"}]`),
		ex("bob", "POST", "http://lab/reset/prefix-qwertyuiop", 200, `{"doc_id":"QWERTYUIOP"}`, `{}`),
	})
	if len(entries) != 1 || strings.Contains(strings.ToLower(entries[0].Template), "qwertyuiop") {
		t.Fatalf("case-variant value leaked into template: %+v", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"document-xyz"}]`),
		ex("bob", "POST", "http://lab/reset/document_xyz", 200, `{"doc_id":"document-xyz"}`, `{}`),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "document") {
		t.Fatalf("separator-variant value leaked into template: %+v", entries)
	}

	handBuilt := Entry{
		SourceIdentity: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
		UsingIdentity:  "bob",
		Template:       "/reset/abc12345secret",
		Field:          "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4_id",
		Uses:           1,
		Served:         1,
		Verdict:        VerdictServed,
	}
	detail := handBuilt.Detail()
	for _, leaked := range []string{"a1b2c3d4", "abc12345secret"} {
		if strings.Contains(detail, leaked) {
			t.Errorf("hand-built entry leaked %q into detail %q", leaked, detail)
		}
	}
}
