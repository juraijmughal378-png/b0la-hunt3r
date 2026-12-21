package chainleak

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave38 (2026-12-20), reviewer second pass over
// wave9: sentinel patterns, encoded-variant labels,
// secret/email fields inside multi-word labels, GraphQL
// list/negative/variable-definition arguments, NDJSON and
// JSONP bodies, XML CDATA, semicolon form pairs, multipart
// name spellings, digit-block
// lookalikes, over-long values and separator-splice cost.

func wave38Chain(disclose, use models.Exchange) []Entry {
	return Analyze([]models.Exchange{disclose, use})
}

func TestWave38SentinelValuesStayQuiet(t *testing.T) {
	for _, value := range []string{"--------", "........", "abababab", "12121212", "ab-ab-ab-ab"} {
		entries := wave38Chain(
			ex("alice", "GET", "https://a.test/x", 200, "", `{"order_id":"`+value+`"}`),
			ex("bob", "GET", "https://a.test/orders/"+value, 200, "", `{}`))
		if len(entries) != 0 {
			t.Errorf("sentinel %q chained: %+v, want none", value, entries)
		}
	}
	// A merely similar real ID still chains.
	entries := wave38Chain(
		ex("alice", "GET", "https://a.test/x", 200, "", `{"order_id":"abcabcab99"}`),
		ex("bob", "GET", "https://a.test/orders/abcabcab99", 200, "", `{}`))
	if len(entries) != 1 {
		t.Errorf("real ID: entries = %+v, want one chain", entries)
	}
}

func TestWave38EncodedVariantLabelsNeverPrint(t *testing.T) {
	disclose := ex("alice", "GET", "https://a.test/orders", 200, "", `{"order_id":123456}`)
	for _, label := range []string{
		"31 32 33 34 35 36", // hex, separator-spliced
		"31:32:33:34:35:36", // hex, colon-spliced
		"MTIz\nNDU2",        // base64 split over lines
		"\\u0031\\u0032\\u0033\\u0034\\u0035\\u0036", // unicode escapes
		"bob alice@example.test",                     // email as second field
	} {
		entries := wave38Chain(disclose,
			ex(label, "GET", "https://a.test/orders/123456", 200, "", `{}`))
		if len(entries) != 1 || entries[0].UsingIdentity != "{redacted}" {
			t.Errorf("label %q: entries = %+v, want one redacted using identity", label, entries)
		}
	}
	// An ordinary multi-word label still prints whole.
	entries := wave38Chain(disclose,
		ex("bob smith", "GET", "https://a.test/orders/123456", 200, "", `{}`))
	if len(entries) != 1 || entries[0].UsingIdentity != "bob smith" {
		t.Errorf("multi-word label: entries = %+v, want bob smith", entries)
	}
}

func TestWave38GraphQLArguments(t *testing.T) {
	disclose := ex("alice", "GET", "https://a.test/orders", 200, "", `{"order_id":123456}`)
	for _, query := range []string{
		`{ orders(order_ids: [123456, 234567]) { id } }`,
		`{ orders(ids: [123456]) { id } }`,
	} {
		entries := wave38Chain(disclose,
			ex("bob", "POST", "https://a.test/graphql", 200, `{"query":"`+query+`"}`, `{}`))
		if len(entries) != 1 {
			t.Errorf("query %s: entries = %+v, want one chain", query, entries)
		}
	}
	// Negative numeric IDs chain; a variable definition's
	// type name is not a value.
	entries := wave38Chain(
		ex("alice", "GET", "https://a.test/x", 200, "", `{"order_id":-123456}`),
		ex("bob", "POST", "https://a.test/graphql", 200,
			`{"query":"{ order(id: -123456) { id } }"}`, `{}`))
	if len(entries) != 1 {
		t.Errorf("negative GraphQL ID: entries = %+v, want one chain", entries)
	}
	entries = wave38Chain(
		ex("alice", "GET", "https://a.test/x", 200, "", `{"order_id":"OrderIdentifier"}`),
		ex("bob", "POST", "https://a.test/graphql", 200,
			`{"query":"query($order_id: OrderIdentifier) { order(id: $order_id) { id } }"}`, `{}`))
	if len(entries) != 0 {
		t.Errorf("variable definition chained: %+v, want none", entries)
	}
}

func TestWave38BodyShapes(t *testing.T) {
	disclose := ex("alice", "GET", "https://a.test/orders", 200, "", `{"order_id":123456}`)
	uses := []string{
		`{"order_id":123456}` + "\n" + `{"order_id":234567}`, // NDJSON
		`callback({"order_id":123456});`,                     // JSONP
		`<order><order_id><![CDATA[123456]]></order_id></order>`,
		`other=1;order_id=123456`, // semicolon form pairs
		"--b\r\nContent-Disposition: form-data; name='order_id'\r\n\r\n123456\r\n--b--",
		"--b\r\nContent-Disposition: form-data; name=order_id\r\n\r\n123456\r\n--b--",
	}
	for _, body := range uses {
		entries := wave38Chain(disclose,
			ex("bob", "POST", "https://a.test/orders", 200, body, `{}`))
		if len(entries) != 1 {
			t.Errorf("request body %q: entries = %+v, want one chain", body, entries)
		}
	}
	// NDJSON disclosure counts too.
	entries := wave38Chain(
		ex("alice", "GET", "https://a.test/orders", 200, "",
			"{\"order_id\":123456}\n{\"order_id\":234567}"),
		ex("bob", "GET", "https://a.test/orders/234567", 200, "", `{}`))
	if len(entries) != 1 {
		t.Errorf("NDJSON disclosure: entries = %+v, want one chain", entries)
	}
}

func TestWave38EncodedAndLookalikeUses(t *testing.T) {
	disclose := ex("alice", "GET", "https://a.test/orders", 200, "", `{"order_id":123456}`)
	for _, rawURL := range []string{
		"https://a.test/orders/%D9%A1%D9%A2%D9%A3%D9%A4%D9%A5%D9%A6", // Arabic-Indic digits
	} {
		entries := wave38Chain(disclose, ex("bob", "GET", rawURL, 200, "", `{}`))
		if len(entries) != 1 {
			t.Errorf("%s: entries = %+v, want one chain", rawURL, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Template, "123456") {
			t.Errorf("%s: template leaked value: %q", rawURL, entries[0].Template)
		}
	}
}

func TestWave38DoubleEncodedUseStaysQuiet(t *testing.T) {
	// A double-encoded spelling decodes once on the server
	// to a literal %31%32... value, not to the disclosed ID
	// (same pin as sensitivefile).
	entries := wave38Chain(
		ex("alice", "GET", "https://a.test/orders", 200, "", `{"order_id":123456}`),
		ex("bob", "GET", "https://a.test/orders/%2531%2532%2533%2534%2535%2536", 200, "", `{}`))
	if len(entries) != 0 {
		t.Errorf("double-encoded use chained: %+v, want none", entries)
	}
}

func TestWave38OverLongValueAndSeparatorSplice(t *testing.T) {
	huge := strings.Repeat("a1", 2000)
	entries := wave38Chain(
		ex("alice", "GET", "https://a.test/x", 200, "", `{"order_id":"`+huge+`"}`),
		ex("bob", "GET", "https://a.test/orders/"+huge, 200, "", `{}`))
	if len(entries) != 0 {
		t.Errorf("over-long value chained: %+v, want none", entries)
	}
	// A separator-spliced segment must not cost quadratic
	// suffix copies, and the ID after the last separator
	// still counts.
	disclose := ex("alice", "GET", "https://a.test/orders", 200, "", `{"order_id":123456}`)
	spliced := "https://a.test/orders/" + strings.Repeat("x:", 50000) + "123456"
	start := time.Now()
	entries = wave38Chain(disclose, ex("bob", "GET", spliced, 200, "", `{}`))
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("separator splice took %v, want bounded", elapsed)
	}
	if len(entries) != 1 {
		t.Errorf("spliced use: entries = %+v, want one chain", entries)
	}
}

func TestWave38HandBuiltDetailCountsClamped(t *testing.T) {
	d := Entry{SourceIdentity: "alice", UsingIdentity: "bob", Template: "/orders/{id}",
		Field: "order_id", Uses: -1, Served: -2, Refused: -3}.Detail()
	if strings.Contains(d, "-") && !strings.Contains(d, "—") {
		t.Errorf("detail %q carries a negative count", d)
	}
	if !strings.Contains(d, "0 use(s), 0 served, 0 refused") {
		t.Errorf("detail %q must clamp counts at zero", d)
	}
}
