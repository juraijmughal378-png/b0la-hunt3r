package jsonx

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Direct Canonical renderer must stay byte-identical to the
// old toPlain + Encoder(EscapeHTML=false) path.
func TestCanonicalDirectMatchesEncoder20261224(t *testing.T) {
	docs := []string{
		`{"b":1,"a":[true,false,null,"x<y>&z"]}`,
		`{"s":"quote\" back\\ slash/ tab\t nl\n cr\r bell\u0007"}`,
		`{"u":"héllo → ☃ \u2028 \u2029"}`,
		`[1,2.50,1e10,-0,123456789012345678901234567890]`,
		`{"empty":{},"arr":[],"s":""}`,
		`{"dup":1,"dup":2}`,
		`"top string <>&"`,
		`42`,
		`null`,
	}
	for _, doc := range docs {
		v, err := Parse([]byte(doc))
		if err != nil {
			t.Fatalf("Parse(%s): %v", doc, err)
		}
		got, err := Canonical(v)
		if err != nil {
			t.Fatalf("Canonical(%s): %v", doc, err)
		}
		plain, err := toPlain(v, 0)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(plain); err != nil {
			t.Fatal(err)
		}
		want := bytes.TrimRight(buf.Bytes(), "\n")
		if !bytes.Equal(got, want) {
			t.Errorf("Canonical(%s) = %s, want %s", doc, got, want)
		}
	}
	// Hand-built shapes: invalid UTF-8, nil slice/map/Object,
	// duplicate Keys, key missing from Values, exotic scalar.
	cases := []any{
		"bad\xffutf8\xfe",
		[]any(nil),
		map[string]any(nil),
		(*Object)(nil),
		&Object{Keys: []string{"a", "a", "b"}, Values: map[string]any{"a": json.Number("1")}},
		map[string]any{"z": 1.5, "a": "<tag>"},
		[]any{int64(7), 2.5, "x"},
		strings.Repeat("é", 50),
	}
	for i, v := range cases {
		got, err := Canonical(v)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		plain, err := toPlain(v, 0)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(plain); err != nil {
			t.Fatal(err)
		}
		want := bytes.TrimRight(buf.Bytes(), "\n")
		if !bytes.Equal(got, want) {
			t.Errorf("case %d Canonical = %s, want %s", i, got, want)
		}
	}
	if _, err := Canonical(json.Number("not-a-number")); err == nil {
		t.Errorf("invalid Number must error")
	}
}
