package jsonx

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Adversarial hardening, 2026-12-19. Earlier waves pinned the
// basic contract (Python-parity duplicate keys, trailing-data
// rejection, a nesting cap, literal numbers). This wave attacks
// the seams between those rules: duplicates whose first value
// is null or whose type changes, trailing bytes that are
// whitespace in other grammars but not JSON, the exact depth
// boundary (not just far beyond it), wide-but-shallow documents
// (size must not be confused with depth), and number literals
// that are valid-but-unusual or invalid-but-plausible when
// hand-built. A hostile target body reaches Parse directly, so
// every case here must error or render valid JSON — never
// panic, hang, or silently accept a second document.

// Duplicate keys: the seen-check must be keyed on existence,
// not on a non-nil first value. {"a":null,"a":1} must keep one
// key at its first position with the last value, and the
// reverse order must end at null — a Values[key] != nil check
// would re-append the key in the first case.
func TestHardening20261219DuplicateNullAndTypeChange(t *testing.T) {
	cases := []struct{ doc, wantDumps string }{
		{`{"a": null, "b": 1, "a": 2}`, `{"a": 2, "b": 1}`},
		{`{"a": 1, "b": 1, "a": null}`, `{"a": null, "b": 1}`},
		{`{"a": {"x": 1}, "a": [1, 2]}`, `{"a": [1, 2]}`},
		{`{"a": [1, 2], "a": {"x": 1}}`, `{"a": {"x": 1}}`},
		{`{"a": "s", "a": true, "a": 3}`, `{"a": 3}`},
		{`{"": 1, "": 2}`, `{"": 2}`},
		{"{\"\\u0000\": 1, \"\\u0000\": 2}", "{\"\\u0000\": 2}"},
		{`[{"k": 1, "k": 2}, {"k": 3, "k": 4}]`, `[{"k": 2}, {"k": 4}]`},
	}
	for _, tc := range cases {
		v, err := Parse([]byte(tc.doc))
		if err != nil {
			t.Fatalf("Parse(%s): %v", tc.doc, err)
		}
		if got := Dumps(v); got != tc.wantDumps {
			t.Errorf("Dumps(Parse(%s)) = %s, want %s", tc.doc, got, tc.wantDumps)
		}
		out, err := Canonical(v)
		if err != nil {
			t.Fatalf("Canonical(%s): %v", tc.doc, err)
		}
		if _, err := Parse(out); err != nil {
			t.Errorf("Canonical(%s) = %s, not re-parseable: %v", tc.doc, out, err)
		}
	}

	// Keys that differ only in unicode normalisation are
	// distinct keys (Python dict parity): composed é vs
	// e + combining acute must not dedupe into one.
	v, err := Parse([]byte("{\"\u00e9\": 1, \"e\u0301\": 2}"))
	if err != nil {
		t.Fatal(err)
	}
	if obj := v.(*Object); len(obj.Keys) != 2 {
		t.Fatalf("normalisation-variant keys deduped: %v", obj.Keys)
	}

	// A flood of duplicates must not grow Keys: 10000 repeats
	// of one key stay one key, last value wins.
	var sb strings.Builder
	sb.WriteString("{")
	for i := 0; i < 10000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"k":%d`, i)
	}
	sb.WriteString("}")
	v, err = Parse([]byte(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*Object)
	if len(obj.Keys) != 1 || obj.Keys[0] != "k" {
		t.Fatalf("10000 duplicates gave keys %v", obj.Keys)
	}
	if got := Dumps(v); got != `{"k": 9999}` {
		t.Fatalf("Dumps(10000 duplicates) = %s", got)
	}
}

// Hand-built Objects at the duplicate seam: Dumps and Canonical
// must agree on missing values (null), extra Values entries
// (ignored), and a nil Values map — a disagreement would make
// evidence packs and canonical hashes describe different data.
func TestHardening20261219HandBuiltObjectAgreement(t *testing.T) {
	objs := []*Object{
		{Keys: []string{"a", "b"}, Values: map[string]any{"a": json.Number("1")}},
		{Keys: []string{"a"}, Values: map[string]any{"a": json.Number("1"), "ghost": json.Number("2")}},
		{Keys: []string{"a"}, Values: nil},
		{Keys: nil, Values: map[string]any{"ghost": json.Number("2")}},
	}
	for i, obj := range objs {
		dumped := Dumps(obj)
		out, err := Canonical(obj)
		if err != nil {
			t.Fatalf("case %d Canonical: %v", i, err)
		}
		dv, err := Parse([]byte(dumped))
		if err != nil {
			t.Fatalf("case %d Dumps = %q, not valid JSON: %v", i, dumped, err)
		}
		cv, err := Parse(out)
		if err != nil {
			t.Fatalf("case %d Canonical = %q, not valid JSON: %v", i, out, err)
		}
		dc, _ := Canonical(dv)
		cc, _ := Canonical(cv)
		if string(dc) != string(cc) {
			t.Errorf("case %d: Dumps %q and Canonical %q describe different values", i, dumped, out)
		}
		if strings.Contains(dumped, "ghost") || strings.Contains(string(out), "ghost") {
			t.Errorf("case %d: extra Values entry leaked: Dumps %q Canonical %q", i, dumped, out)
		}
	}
}

// Trailing data: bytes that are whitespace or comments in
// other grammars are not JSON whitespace (only space, tab, LF,
// CR are), and a second value glued on without any separator
// is still a second document. All must error, at both ends.
func TestHardening20261219TrailingNonJSONWhitespaceAndGlued(t *testing.T) {
	bad := []string{
		"{}\f", "{}\v", "{}\u00a0", "{}\u2003", "{}\u2028",
		"\f{}", "\v[]", "\u00a0{}", // leading, same rule
		"{}//comment", "{}/*comment*/", "//c\n{}",
		"{}[]", "[]{}", `{"a":1}{"b":2}`, `"x""y"`,
		"1a", "1,2", "truefalse", "nullnull", "falsey",
		"[1,2]]extra", `{"a":1},`, "1;", "[];",
	}
	for _, doc := range bad {
		if v, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q) = %v, want trailing-data error", doc, v)
		}
	}
	// The four legal whitespace bytes, mixed and repeated,
	// around every top-level shape stay legal.
	for _, doc := range []string{
		" \t\r\n{}\r\n\t ", "\t[1]\n", "  true\r", "\n\"x\" ", " 1.5\t",
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("Parse(%q) legal whitespace rejected: %v", doc, err)
		}
	}
}

// Depth boundary: exactly MaxDepth nested arrays around a
// scalar parse and render re-parseably; a few levels past the
// cap — array, object, or mixed — error with the nesting
// message, never a panic or a silently truncated value.
func TestHardening20261219DepthBoundaryExact(t *testing.T) {
	atCap := strings.Repeat("[", MaxDepth) + "1" + strings.Repeat("]", MaxDepth)
	v, err := Parse([]byte(atCap))
	if err != nil {
		t.Fatalf("Parse at MaxDepth=%d: %v", MaxDepth, err)
	}
	out, err := Canonical(v)
	if err != nil {
		t.Fatalf("Canonical at MaxDepth: %v", err)
	}
	if string(out) != atCap {
		t.Fatalf("Canonical at MaxDepth changed document (len %d, want %d)", len(out), len(atCap))
	}
	if got := Dumps(v); got != atCap {
		t.Fatalf("Dumps at MaxDepth changed document (len %d)", len(got))
	}

	over := map[string]string{
		"array":  strings.Repeat("[", MaxDepth+5) + "1" + strings.Repeat("]", MaxDepth+5),
		"object": strings.Repeat(`{"a":`, MaxDepth+5) + "1" + strings.Repeat("}", MaxDepth+5),
		"mixed":  strings.Repeat(`{"a":[`, (MaxDepth/2)+5) + "1" + strings.Repeat("]}", (MaxDepth/2)+5),
		"empty":  strings.Repeat("[", MaxDepth+5) + strings.Repeat("]", MaxDepth+5),
	}
	for name, doc := range over {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse %s nesting past MaxDepth succeeded, want error", name)
		} else if !strings.Contains(err.Error(), "nesting") {
			t.Errorf("Parse %s past MaxDepth error = %v, want nesting cap error", name, err)
		}
	}
}

// Size is not depth: wide, shallow documents — many elements,
// many keys, a megabyte string — are legitimate target
// responses. Parse imposes no byte cap of its own (callers cap
// bodies with LimitReader before Parse), so these must parse
// and round-trip intact rather than fail on an invented limit.
func TestHardening20261219WideShallowDocuments(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := 0; i < 200000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, "%d", i)
	}
	sb.WriteString("]")
	v, err := Parse([]byte(sb.String()))
	if err != nil {
		t.Fatalf("Parse 200k-element array: %v", err)
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 200000 {
		t.Fatalf("200k array parsed as %T len %d", v, len(arr))
	}
	if n, ok := arr[199999].(json.Number); !ok || n.String() != "199999" {
		t.Fatalf("last element = %v", arr[199999])
	}
	out, err := Canonical(v)
	if err != nil || string(out) != sb.String() {
		t.Fatalf("Canonical 200k array err=%v len=%d want %d", err, len(out), sb.Len())
	}

	sb.Reset()
	sb.WriteString("{")
	for i := 0; i < 50000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"k%05d":%d`, i, i)
	}
	sb.WriteString("}")
	v, err = Parse([]byte(sb.String()))
	if err != nil {
		t.Fatalf("Parse 50k-key object: %v", err)
	}
	if obj := v.(*Object); len(obj.Keys) != 50000 || obj.Keys[0] != "k00000" || obj.Keys[49999] != "k49999" {
		t.Fatalf("50k object keys wrong: %d keys", len(obj.Keys))
	}

	big := `{"blob":"` + strings.Repeat("A", 1<<20) + `"}`
	v, err = Parse([]byte(big))
	if err != nil {
		t.Fatalf("Parse 1MiB string value: %v", err)
	}
	if s, ok := v.(*Object).Values["blob"].(string); !ok || len(s) != 1<<20 {
		t.Fatalf("1MiB string value truncated: %T", v.(*Object).Values["blob"])
	}
}

// Numbers: valid-but-unusual literals keep their exact form
// and stay distinct from numerically-equal spellings (1, 1.0
// and 1e0 are different literals; collapsing them would make
// canonical hashes claim two different responses are equal).
// Invalid spellings are rejected by Parse, and hand-built
// invalid json.Number values render as null in Dumps / error
// in Canonical, nested as well as top-level.
func TestHardening20261219NumberLiteralForms(t *testing.T) {
	valid := []string{
		"1E+09", "1e007", "-0.0e-0", "0.5000", "123e-7",
		"0", "-0", "10", "1.0", "1e0", "100e-2",
	}
	seen := map[string]string{}
	for _, lit := range valid {
		v, err := Parse([]byte(lit))
		if err != nil {
			t.Fatalf("Parse(%s): %v", lit, err)
		}
		out, err := Canonical(v)
		if err != nil || string(out) != lit {
			t.Fatalf("Canonical(%s) = %s, %v", lit, out, err)
		}
		if got := Dumps(v); got != lit {
			t.Fatalf("Dumps(%s) = %s", lit, got)
		}
		if prev, dup := seen[string(out)]; dup {
			t.Fatalf("literals %s and %s collapsed to one canonical form %s", prev, lit, out)
		}
		seen[string(out)] = lit
	}

	invalid := []string{
		"01", "+1", "1.", ".5", "1e", "1e+", "-", "-.5",
		"0x10", "1_000", "1..2", "1ee2", "+.5", "--1",
		"NaN", "Infinity", "-Infinity", "1e1.5", "0b1",
	}
	for _, lit := range invalid {
		if v, err := Parse([]byte(lit)); err == nil {
			t.Errorf("Parse(%q) = %v, want error", lit, v)
		}
		// Same spelling hand-built: never emitted verbatim.
		n := json.Number(lit)
		if got := Dumps(n); got != "null" {
			t.Errorf("Dumps(json.Number(%q)) = %q, want null", lit, got)
		}
		if _, err := Canonical(n); err == nil {
			t.Errorf("Canonical(json.Number(%q)) succeeded, want error", lit)
		}
		if got := Dumps([]any{n}); got != "[null]" {
			t.Errorf("Dumps([json.Number(%q)]) = %q, want [null]", lit, got)
		}
		if _, err := Canonical(&Object{
			Keys:   []string{"n"},
			Values: map[string]any{"n": n},
		}); err == nil {
			t.Errorf("Canonical(object with json.Number(%q)) succeeded, want error", lit)
		}
	}
	// Whitespace-padded hand-built numbers are invalid too.
	for _, lit := range []string{" 1", "1 ", "\t1\n"} {
		if got := Dumps(json.Number(lit)); got != "null" {
			t.Errorf("Dumps(json.Number(%q)) = %q, want null", lit, got)
		}
		if _, err := Canonical(json.Number(lit)); err == nil {
			t.Errorf("Canonical(json.Number(%q)) succeeded, want error", lit)
		}
	}
}
