package soft200

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave5D (2026-12-22 evening): direct tests for the
// marker-decoding and distinctiveness helpers. These sit
// under the soft-200 judge: if an encoded canary is not
// decoded, a leaked private body can be misread as an
// enforced refusal.

func TestWave5DNonGenericWordCount(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"access denied", 0},                  // pure boilerplate
		{"Access DENIED!", 0},                 // case/punct folded
		{"access denied to alice account", 1}, // only alice is specific
		{"alice bob carol", 3},
		{"123 456", 2}, // digits are words here
		{"!!! ???", 0}, // no words at all
	}
	for _, tc := range cases {
		if got := nonGenericWordCount(tc.in); got != tc.want {
			t.Errorf("nonGenericWordCount(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestWave5DHTMLEntityDecode(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"a&amp;b", "a&b"},
		{"&lt;tag&gt;", "<tag>"},
		{"&quot;q&quot; &apos;s&apos;", `"q" 's'`},
		{"canary&#45;marker", "canary-marker"},  // decimal
		{"canary&#x2d;marker", "canary-marker"}, // hex lower
		{"canary&#X2D;marker", "canary-marker"}, // hex upper
		{"&#233;", "é"},
		{"&unknown;", "&unknown;"},                       // unknown named entity left as-is
		{"&#xZZ;", "&#xZZ;"},                             // malformed numeric left as-is
		{"&#;", "&#;"},                                   // empty numeric left as-is
		{"a & b", "a & b"},                               // bare ampersand, no semicolon in window
		{"&amp", "&amp"},                                 // unterminated
		{"&verylongentityname;", "&verylongentityname;"}, // past scan window
		{"&#x110000;", "&#x110000;"},                     // out of rune range
		{"", ""},
	}
	for _, tc := range cases {
		if got := htmlEntityDecode(tc.in); got != tc.want {
			t.Errorf("htmlEntityDecode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWave5DUnescapeJSONEscapes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{`a\nb\tc\rd\be\ff`, "a\nb\tc\rd\be\ff"},
		{`\"quoted\" \\ slash \/`, `"quoted" \ slash /`},
		{`canary\u002dmarker`, "canary-marker"},
		{`é`, "é"},
		{`\ud83d\ude00`, "\U0001F600"}, // surrogate pair
		{`\ud83dX`, `\ud83dX`},         // lone high surrogate left as-is
		{`\uZZZZ`, `\uZZZZ`},           // malformed hex left as-is
		{`\u12`, `\u12`},               // truncated escape left as-is
		{`\q`, `\q`},                   // unknown escape left as-is
		{`trailing\`, `trailing\`},     // trailing backslash kept
		{"", ""},
	}
	for _, tc := range cases {
		if got := unescapeJSONEscapes(tc.in); got != tc.want {
			t.Errorf("unescapeJSONEscapes(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWave5DShapeOfValue(t *testing.T) {
	if shapeOfValue(nil, 0) != shapeEmpty {
		t.Error("nil must be shapeEmpty")
	}
	if shapeOfValue([]any{}, 0) != shapeEmpty {
		t.Error("empty array must be shapeEmpty")
	}
	if shapeOfValue("   ", 0) != shapeEmpty {
		t.Error("blank string must be shapeEmpty")
	}
	if shapeOfValue("alice private note", 0) != shapeData {
		t.Error("substantive string must be shapeData")
	}
	if shapeOfValue(true, 0) != shapeData || shapeOfValue(json.Number("3"), 0) != shapeData {
		t.Error("bool/number leaves must be shapeData")
	}
	// One data element makes the whole array data, even
	// beside error/empty elements.
	mixed := []any{map[string]any{"error": "denied"}, "alice private note"}
	if shapeOfValue(mixed, 0) != shapeData {
		t.Error("array with a data element must be shapeData")
	}
	// Past the depth cap the shape is undecidable and must
	// fail safe to data, never error/empty.
	if shapeOfValue(nil, maxDepth+1) != shapeData {
		t.Error("past depth cap must be shapeData")
	}
}

func TestWave5DDistinctiveAndSubstantive(t *testing.T) {
	// Long specific string qualifies; boilerplate does not.
	if !distinctiveValue("alice private diary entry number seven") {
		t.Error("long specific string must be distinctive")
	}
	if distinctiveValue("access denied") {
		t.Error("boilerplate must not be distinctive")
	}
	if distinctiveValue(42) || distinctiveValue(true) || distinctiveValue(nil) {
		t.Error("scalar non-string must not be distinctive")
	}
	// Two substantive fields qualify together; one generic
	// field alone does not.
	two := map[string]any{"name": "alice wonderland", "city": "muzaffarabad town"}
	if !distinctiveValue(two) {
		t.Error("two substantive fields must be distinctive")
	}
	if distinctiveValue(map[string]any{"name": "alice"}) {
		t.Error("single short field must not be distinctive")
	}
	// A substantive private field qualifies on its own.
	priv := map[string]any{"balance": json.Number("12345")}
	if !distinctiveValue(priv) {
		t.Error("substantive private balance must be distinctive")
	}
	// substantivePrivateValue table.
	if substantivePrivateValue("short") {
		t.Error("5-char string must not be substantive")
	}
	if !substantivePrivateValue("alice secret") {
		t.Error("specific string must be substantive")
	}
	if substantivePrivateValue(json.Number("0")) {
		t.Error("zero number must not be substantive")
	}
	if !substantivePrivateValue(json.Number("-3")) {
		t.Error("non-zero number must be substantive")
	}
	if substantivePrivateValue(json.Number("notanumber")) {
		t.Error("unparseable number must not be substantive")
	}
	if substantivePrivateValue(map[string]any{}) || !substantivePrivateValue(map[string]any{"a": 1}) {
		t.Error("map substantive iff non-empty")
	}
	if substantivePrivateValue([]any{}) || !substantivePrivateValue([]any{1}) {
		t.Error("slice substantive iff non-empty")
	}
	if substantivePrivateValue(true) || substantivePrivateValue(nil) {
		t.Error("bool/nil must not be substantive")
	}
}

func TestWave5DCanonicalNumberBounds(t *testing.T) {
	// Equal rationals canonicalise identically.
	if canonicalNumber("1.0") != canonicalNumber("1") {
		t.Error("1.0 and 1 must canonicalise the same")
	}
	if canonicalNumber("1e2") != canonicalNumber("100") {
		t.Error("1e2 and 100 must canonicalise the same")
	}
	// Distinct large integers stay distinct (no float merge).
	if canonicalNumber("9007199254740993") == canonicalNumber("9007199254740992") {
		t.Error("adjacent large integers must stay distinct")
	}
	// Absurd exponents keep raw spelling (fail safe, no
	// megabyte expansion).
	big := "1e1000000"
	if got := canonicalNumber(big); got != big {
		t.Errorf("canonicalNumber(%q) = %q, want raw", big, got)
	}
	if got := canonicalNumber("1e-1000000"); got != "1e-1000000" {
		t.Errorf("negative absurd exponent = %q, want raw", got)
	}
	if got := canonicalNumber("notanumber"); got != "notanumber" {
		t.Errorf("garbage = %q, want raw", got)
	}
	// canonical() masks per-request volatile values but
	// keeps presence; object timestamps are NOT masked
	// (review R1: masking them manufactured equality).
	a, okA := canonical(map[string]any{"id": json.Number("7"), "request_id": "r1"}, 0)
	b, okB := canonical(map[string]any{"id": json.Number("7"), "request_id": "r2"}, 0)
	if !okA || !okB || a != b {
		t.Errorf("volatile-masked canonical differs: %q vs %q", a, b)
	}
	if !strings.Contains(a, "<volatile>") {
		t.Errorf("canonical %q lacks volatile mask", a)
	}
	u1, _ := canonical(map[string]any{"updated_at": "t1"}, 0)
	u2, _ := canonical(map[string]any{"updated_at": "t2"}, 0)
	if u1 == u2 {
		t.Error("updated_at must stay compared, not volatile-masked")
	}
	// Unsupported leaf type and depth overflow report !ok.
	if _, ok := canonical(make(chan int), 0); ok {
		t.Error("chan leaf must report !ok")
	}
	deep := any("x")
	for i := 0; i < maxDepth+3; i++ {
		deep = []any{deep}
	}
	if _, ok := canonical(deep, 0); ok {
		t.Error("past depth cap must report !ok")
	}
}
