package differ

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// Wave5D (2026-12-22 evening): direct tests for the key
// classifiers and the bounded excerpt renderer, which the
// end-to-end diff tests only reached partially. The
// classifiers decide what gets masked/preserved, so a
// regression here silently changes proof material.

func TestWave5DVolatileAndIDKeyClassifiers(t *testing.T) {
	volatile := []string{"createdAt", "updated_at", "deletedAt", "timestamp",
		"viewCount", "like_count", "commentCount", "views", "downloads", "expiresAt"}
	for _, k := range volatile {
		if !isVolatileKey(k) {
			t.Errorf("isVolatileKey(%q) = false, want true", k)
		}
	}
	// Segment boundaries required: these merely contain a
	// volatile-looking substring and are content.
	for _, k := range []string{"account", "discount", "format", "title", "countertop", ""} {
		if isVolatileKey(k) {
			t.Errorf("isVolatileKey(%q) = true, want false", k)
		}
	}
	ids := []string{"id", "owner_id", "ownerId", "uuid", "document_uuid", "iD"}
	for _, k := range ids {
		if !isIDKey(k) {
			t.Errorf("isIDKey(%q) = false, want true", k)
		}
	}
	for _, k := range []string{"title", "identity", "name", ""} {
		if isIDKey(k) {
			t.Errorf("isIDKey(%q) = true, want false", k)
		}
	}
	// Documented deliberate over-match: separator-less
	// compounds ending in id preserve the value.
	if !isIDKey("valid") {
		t.Error("isIDKey(valid) = false, want documented over-match true")
	}
}

func TestWave5DTokenShapedKey(t *testing.T) {
	if tokenShapedKey(strings.Repeat("a", 31)) {
		t.Error("31-char key must not be token-shaped (threshold is 32)")
	}
	if !tokenShapedKey(strings.Repeat("aB3-_+/=", 4)) { // exactly 32
		t.Error("32-char base64url/base64-alphabet key must be token-shaped")
	}
	for _, k := range []string{
		strings.Repeat("a", 31) + " ", // space breaks the alphabet
		strings.Repeat("a", 31) + ".", // dot (JWT separator is not in set)
		strings.Repeat("a", 31) + "@", // email-shaped, handled elsewhere
		strings.Repeat("é", 32),       // non-ASCII bytes
		"",
	} {
		if tokenShapedKey(k) {
			t.Errorf("tokenShapedKey(%q) = true, want false", k)
		}
	}
}

func TestWave5DRenderExcerptAllShapes(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  string
	}{
		{"nil", nil, "null"},
		{"true", true, "true"},
		{"false", false, "false"},
		{"string", "hi", `"hi"`},
		{"number", json.Number("12.50"), "12.50"},
		{"array", []any{json.Number("1"), "x", nil, true}, `[1,"x",null,true]`},
		{"map sorted", map[string]any{"b": json.Number("2"), "a": json.Number("1")}, `{"a":1,"b":2}`},
		{"empty array", []any{}, "[]"},
		{"empty map", map[string]any{}, "{}"},
		{"nested", map[string]any{"a": []any{map[string]any{"b": "c"}}}, `{"a":[{"b":"c"}]}`},
		{"default marshal", 42, "42"},
		{"default float", 1.5, "1.5"},
	}
	for _, tc := range cases {
		if got := renderExcerpt(tc.value); got != tc.want {
			t.Errorf("%s: renderExcerpt = %q, want %q", tc.name, got, tc.want)
		}
	}
	// jsonx.Object renders with sorted, de-duplicated keys.
	obj := &jsonx.Object{
		Keys:   []string{"b", "a", "b"},
		Values: map[string]any{"a": "1", "b": "2"},
	}
	if got := renderExcerpt(obj); got != `{"a":"1","b":"2"}` {
		t.Errorf("object excerpt = %q", got)
	}
	var nilObj *jsonx.Object
	if got := renderExcerpt(nilObj); got != "null" {
		t.Errorf("nil object excerpt = %q, want null", got)
	}
	// Unmarshalable default value renders nothing rather
	// than panicking (excerpt is best-effort diagnostics).
	if got := renderExcerpt(make(chan int)); got != "" {
		t.Errorf("chan excerpt = %q, want empty", got)
	}
}

func TestWave5DRenderExcerptBoundedAndEscaped(t *testing.T) {
	// Oversized string: bounded to maxExcerpt + ellipsis,
	// never the full subtree.
	got := renderExcerpt(strings.Repeat("x", 500))
	if len(got) > maxExcerpt+len("…") || !strings.HasSuffix(got, "…") {
		t.Errorf("oversized excerpt len=%d suffix ok=%v", len(got), strings.HasSuffix(got, "…"))
	}
	// Oversized array/map stop early too.
	big := make([]any, 200)
	for i := range big {
		big[i] = "abcdefghij"
	}
	if got := renderExcerpt(big); len(got) > maxExcerpt+len("…") {
		t.Errorf("big array excerpt len=%d", len(got))
	}
	bigMap := map[string]any{}
	for i := 0; i < 50; i++ {
		bigMap[strings.Repeat("k", i+1)] = "v"
	}
	if got := renderExcerpt(bigMap); len(got) > maxExcerpt+len("…") {
		t.Errorf("big map excerpt len=%d", len(got))
	}
	// String escaping: quote, backslash, whitespace controls
	// and other C0 controls as \u00XX.
	got = renderExcerpt("a\"b\\c\nd\re\tf\x01g\x7fh")
	want := `"a\"b\\c\nd\re\tf\u0001g\u007fh"`
	if got != want {
		t.Errorf("escaped excerpt = %q, want %q", got, want)
	}
	// Depth cap: a value nested past maxNormalizeDepth
	// renders truncated instead of recursing forever.
	deep := any("leaf")
	for i := 0; i < maxNormalizeDepth+5; i++ {
		deep = []any{deep}
	}
	if got := renderExcerpt(deep); len(got) > maxExcerpt+len("…") {
		t.Errorf("deep excerpt len=%d", len(got))
	}
	// writeBounded with an already-full builder is a no-op.
	var b strings.Builder
	b.WriteString(strings.Repeat("y", maxExcerpt+1))
	writeBounded(&b, "more", 0)
	if b.Len() != maxExcerpt+1 {
		t.Errorf("full builder grew to %d", b.Len())
	}
	// writeRawBounded cuts on a rune boundary: room for
	// maxExcerpt+1 bytes total, multibyte runes must not
	// be split into invalid UTF-8.
	var b2 strings.Builder
	writeRawBounded(&b2, strings.Repeat("é", 100))
	if !strings.HasPrefix(b2.String(), "é") || len(b2.String()) > maxExcerpt+1 {
		t.Errorf("rune-boundary write len=%d", len(b2.String()))
	}
	for _, r := range b2.String() {
		if r != 'é' {
			t.Fatalf("split rune produced %q", r)
		}
	}
}
