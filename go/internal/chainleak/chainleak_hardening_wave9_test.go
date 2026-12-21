package chainleak

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave9 (2026-12-20): composite use spellings,
// integral-float disclosures, lookalike values, encoded
// value variants in labels, Rails/XML/multipart/GraphQL
// bodies, ULID case, and rune-count strength.

func wave9Chain(t *testing.T, disclose, use models.Exchange) []Entry {
	t.Helper()
	return Analyze([]models.Exchange{disclose, use})
}

func TestWave9CompositeUseSpellings(t *testing.T) {
	disclose := ex("alice", "GET", "https://api.example.test/orders", 200, "", `{"order_id":123456}`)
	for _, rawURL := range []string{
		"https://api.example.test/orders/urn:order:123456",
		"https://api.example.test/orders/order.123456",
		"https://api.example.test/orders/v2.123456",
		"https://api.example.test/orders/foo|123456",
		"https://api.example.test/orders/foo&123456",
		"https://api.example.test/orders?ref=a=b=123456",
	} {
		entries := wave9Chain(t, disclose, ex("bob", "GET", rawURL, 200, "", `{}`))
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%s: entries = %+v, want one served chain", rawURL, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Template, "123456") {
			t.Errorf("%s: template leaked value: %q", rawURL, entries[0].Template)
		}
	}
}

func TestWave9IntegralFloatDisclosure(t *testing.T) {
	use := ex("bob", "GET", "https://api.example.test/orders/123456", 200, "", `{}`)
	for _, resp := range []string{`{"order_id":123456.0}`, `{"order_id":1.23456e5}`} {
		entries := wave9Chain(t, ex("alice", "GET", "https://api.example.test/orders", 200, "", resp), use)
		if len(entries) != 1 {
			t.Errorf("%s: entries = %+v, want one chain", resp, entries)
		}
	}
	// Non-integral and hostile-exponent numbers stay quiet.
	for _, resp := range []string{`{"order_id":123456.5}`, `{"order_id":1e100000}`} {
		entries := wave9Chain(t, ex("alice", "GET", "https://api.example.test/orders", 200, "", resp), use)
		if len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", resp, entries)
		}
	}
}

func TestWave9LookalikeValuesMatch(t *testing.T) {
	cases := []struct{ resp, rawURL string }{
		{`{"order_id":"１２３４５６"}`, "https://api.example.test/orders/123456"},
		{"{\"order_id\":\"123\u200b456\"}", "https://api.example.test/orders/123456"},
		{"{\"order_id\":\"\u0430bcdef1234\"}", "https://api.example.test/orders/abcdef1234"},
		{`{"order_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}`, "https://api.example.test/orders/01arz3ndektsv4rrffq69g5fav"},
	}
	for _, tc := range cases {
		entries := wave9Chain(t,
			ex("alice", "GET", "https://api.example.test/orders", 200, "", tc.resp),
			ex("bob", "GET", tc.rawURL, 200, "", `{}`))
		if len(entries) != 1 {
			t.Errorf("%s -> %s: entries = %+v, want one chain", tc.resp, tc.rawURL, entries)
		}
	}
}

func TestWave9ShortUnicodeValueStaysQuiet(t *testing.T) {
	// 4 runes / 8 bytes is not an 8-character identifier.
	entries := wave9Chain(t,
		ex("alice", "GET", "https://api.example.test/orders", 200, "", `{"order_id":"éééé"}`),
		ex("bob", "GET", "https://api.example.test/orders/%C3%A9%C3%A9%C3%A9%C3%A9", 200, "", `{}`))
	if len(entries) != 0 {
		t.Fatalf("short unicode value chained: %+v, want none", entries)
	}
}

func TestWave9EncodedValueInIdentityNeverPrints(t *testing.T) {
	disclose := ex("alice", "GET", "https://api.example.test/orders", 200, "", `{"order_id":123456}`)
	for _, label := range []string{
		hex.EncodeToString([]byte("123456")),
		base64.StdEncoding.EncodeToString([]byte("123456")),
		"&#49;23456",
	} {
		entries := wave9Chain(t, disclose,
			ex(label, "GET", "https://api.example.test/orders/123456", 200, "", `{}`))
		if len(entries) != 1 || entries[0].UsingIdentity != "{redacted}" {
			t.Errorf("label %q: entries = %+v, want one redacted using identity", label, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), label) {
			t.Errorf("label %q leaked in detail %q", label, entries[0].Detail())
		}
	}
}

func TestWave9BodyShapes(t *testing.T) {
	disclose := ex("alice", "GET", "https://api.example.test/orders", 200, "", `{"order_id":123456}`)
	uses := []string{
		"order[order_id]=123456",
		"<order><order_id>123456</order_id></order>",
		`<order order_id="123456"/>`,
		"--b\r\nContent-Disposition: form-data; name=\"order_id\"\r\n\r\n123456\r\n--b--",
		`{"query":"{ order(id: 123456) { total } }"}`,
	}
	for _, body := range uses {
		entries := wave9Chain(t, disclose,
			ex("bob", "POST", "https://api.example.test/orders", 200, body, `{}`))
		if len(entries) != 1 {
			t.Errorf("request body %q: entries = %+v, want one chain", body, entries)
		}
	}
	// XML disclosure counts too; a non-id GraphQL argument does not.
	entries := wave9Chain(t,
		ex("alice", "GET", "https://api.example.test/orders", 200, "", "<order><order_id>123456</order_id></order>"),
		ex("bob", "GET", "https://api.example.test/orders/123456", 200, "", `{}`))
	if len(entries) != 1 {
		t.Errorf("XML disclosure: entries = %+v, want one chain", entries)
	}
	entries = wave9Chain(t, disclose,
		ex("bob", "POST", "https://api.example.test/graphql", 200,
			`{"query":"{ user(name: \"123456\") { id } }"}`, `{}`))
	if len(entries) != 0 {
		t.Errorf("non-id GraphQL argument chained: %+v, want none", entries)
	}
}
