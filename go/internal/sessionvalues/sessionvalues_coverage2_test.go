package sessionvalues

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were the foundSet replacement
// path (same normalised name seen twice), scalarToStr's
// rejects (bool, float number, null), extractFromJSON's
// array branch and depth cap, parseQSL's bad-escape and
// no-equals drops, and the pairsEqual /
// allChunksHaveEquals false paths.
func TestFoundSetReplaceKeepsFirstPosition(t *testing.T) {
	f := newFoundSet()
	f.set("csrftoken", "csrfToken", "first")
	f.set("sessionid", "sessionId", "abc")
	f.set("csrftoken", "csrf_token", "second")
	items := f.items()
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2", len(items))
	}
	if items[0].name != "csrf_token" || items[0].value != "second" {
		t.Fatalf("first item = %+v, want csrf_token/second in first position", items[0])
	}
	if items[1].name != "sessionId" {
		t.Fatalf("second item = %+v", items[1])
	}
}

func TestScalarToStrRejects(t *testing.T) {
	if _, ok := scalarToStr(true); ok {
		t.Fatalf("bool must be rejected")
	}
	if _, ok := scalarToStr(nil); ok {
		t.Fatalf("null must be rejected")
	}
	if _, ok := scalarToStr(json.Number("1.5")); ok {
		t.Fatalf("float number must be rejected")
	}
	if s, ok := scalarToStr(json.Number("42")); !ok || s != "42" {
		t.Fatalf("integer number = %q, %v", s, ok)
	}
	if s, ok := scalarToStr("tok"); !ok || s != "tok" {
		t.Fatalf("string = %q, %v", s, ok)
	}
}

func TestExtractFromJSONArrayAndDepthCap(t *testing.T) {
	// Array branch: a session field inside a JSON array.
	parsed, err := jsonx.Parse([]byte(`[{"csrfToken": "arr1"}, {"nested": {"csrfToken": "arr2"}}]`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	found := newFoundSet()
	extractFromJSON(parsed, found, 0)
	items := found.items()
	if len(items) != 1 || items[0].value != "arr2" {
		t.Fatalf("array extraction = %+v, want one item arr2 (later sighting replaces)", items)
	}
	// Depth cap: a session field nested deeper than
	// maxLookupDepth (4) is not extracted.
	deep := `{"a": {"b": {"c": {"d": {"e": {"csrfToken": "toodeep"}}}}}}`
	parsed, err = jsonx.Parse([]byte(deep))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	found = newFoundSet()
	extractFromJSON(parsed, found, 0)
	if len(found.items()) != 0 {
		t.Fatalf("over-deep field must not be extracted: %+v", found.items())
	}
	// ... but the same field at depth 4 is.
	shallow := `{"a": {"b": {"c": {"csrfToken": "ok"}}}}`
	parsed, err = jsonx.Parse([]byte(shallow))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	found = newFoundSet()
	extractFromJSON(parsed, found, 0)
	if len(found.items()) != 1 || found.items()[0].value != "ok" {
		t.Fatalf("depth-4 field = %+v", found.items())
	}
}

func TestParseQSLDrops(t *testing.T) {
	got := parseQSL("a=1&noequals&b=%zz&c=2")
	if len(got) != 2 || got[0] != [2]string{"a", "1"} || got[1] != [2]string{"c", "2"} {
		t.Fatalf("parseQSL = %v, want [[a 1] [c 2]]", got)
	}
	if got := parseQSL(""); len(got) != 0 {
		t.Fatalf("empty parseQSL = %v", got)
	}
	// "+" decodes to a space, like Python's parse_qsl.
	got = parseQSL("q=hello+world")
	if len(got) != 1 || got[0][1] != "hello world" {
		t.Fatalf("plus decoding = %v", got)
	}
}

func TestPairsEqualAndChunks(t *testing.T) {
	a := [][2]string{{"a", "1"}, {"b", "2"}}
	b := [][2]string{{"a", "1"}, {"b", "2"}}
	if !pairsEqual(a, b) {
		t.Fatalf("identical pairs must be equal")
	}
	if pairsEqual(a, [][2]string{{"a", "1"}}) {
		t.Fatalf("different lengths must be unequal")
	}
	if pairsEqual(a, [][2]string{{"a", "1"}, {"b", "3"}}) {
		t.Fatalf("different values must be unequal")
	}
	if !allChunksHaveEquals("a=1&b=2") {
		t.Fatalf("all chunks have equals")
	}
	if allChunksHaveEquals("a=1&bare") {
		t.Fatalf("bare chunk must fail")
	}
	// Empty body splits to one empty chunk with no "=",
	// so it fails the check — pin the actual behaviour.
	if allChunksHaveEquals("") {
		t.Fatalf("empty body must fail (one empty chunk, no =)")
	}
}

func TestExtractSessionValuesEndToEnd(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/me", Status: 200,
			ResponseBody: `{"csrfToken": "tok1", "user": {"id": 7}}`},
		{IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/me", Status: 200,
			ResponseBody: `{"csrfToken": "tok2"}`},
	}
	vals := ExtractSessionValues(exchanges)
	if len(vals) != 1 {
		t.Fatalf("values = %+v", vals)
	}
	if vals[0].Value != "tok2" {
		t.Fatalf("final value = %q, want tok2 (later sighting wins)", vals[0].Value)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were IsSessionField's empty
// normalised name, extractFromHTML's unquoted
// attribute value, extractFromExchange's empty body,
// substituteURL's no-change path, substituteBody's
// empty body, and refreshJSON's unchanged and scalar
// paths.
func TestIsSessionFieldEmpty(t *testing.T) {
	if IsSessionField("!!!") {
		t.Fatalf("punctuation-only name must not be a session field")
	}
	if !IsSessionField("csrf_token") || !IsSessionField("nonce") {
		t.Fatalf("session markers must match")
	}
}

func TestExtractFromHTMLUnquotedAttrs(t *testing.T) {
	// Single-quoted values land in the regex's third
	// group, not the second.
	found := newFoundSet()
	extractFromHTML(`<input name='csrf_token' value='tok123'>`, found)
	if len(found.items()) != 1 || found.items()[0].value != "tok123" {
		t.Fatalf("single-quoted attrs = %+v", found.items())
	}
	// A meta tag's content attribute is the value.
	found = newFoundSet()
	extractFromHTML(`<meta name="csrf-token" content="meta-tok">`, found)
	if len(found.items()) != 1 || found.items()[0].value != "meta-tok" {
		t.Fatalf("meta content = %+v", found.items())
	}
}

func TestExtractFromExchangeEmptyBody(t *testing.T) {
	if got := extractFromExchange(models.Exchange{ResponseBody: ""}); got != nil {
		t.Fatalf("empty body = %+v", got)
	}
}

func TestSubstituteURLNoChange(t *testing.T) {
	store := NewSessionValueStore()
	store.Learn([]models.Exchange{getExchange(`{"csrf_token":"fresh-value"}`)})
	ex := models.Exchange{Method: "GET", URL: "https://api.example.test/v1/docs?page=2", Status: 200}
	if got := store.Substitute(ex); got.URL != ex.URL {
		t.Fatalf("unrelated query must be untouched: %q", got.URL)
	}
	// An unparseable URL is returned unchanged.
	ex.URL = "://bad url"
	if got := store.Substitute(ex); got.URL != ex.URL {
		t.Fatalf("unparseable URL = %q", got.URL)
	}
}

func TestSubstituteBodyEmptyAndRefreshJSONScalar(t *testing.T) {
	store := NewSessionValueStore()
	if got := store.substituteBody(""); got != "" {
		t.Fatalf("empty body = %q", got)
	}
	if value, changed := store.refreshJSON("plain", 0); value != "plain" || changed {
		t.Fatalf("scalar refresh = (%v, %v)", value, changed)
	}
	if value, changed := store.refreshJSON(json.Number("42"), 0); value != json.Number("42") || changed {
		t.Fatalf("number refresh = (%v, %v)", value, changed)
	}
}

// refreshJSON array shapes: unchanged array returns the
// same value, depth cap stops recursion (2026-12-12
// extra hardening).
func TestRefreshJSONArrayShapes(t *testing.T) {
	store := NewSessionValueStore()
	arr := []any{"a", json.Number("1")}
	value, changed := store.refreshJSON(arr, 0)
	if changed {
		t.Fatalf("unchanged array reported changed: %v", value)
	}
	deep := []any{[]any{[]any{"x"}}}
	if _, changed := store.refreshJSON(deep, maxLookupDepth); changed {
		t.Fatal("depth-capped refresh reported changed")
	}
}
