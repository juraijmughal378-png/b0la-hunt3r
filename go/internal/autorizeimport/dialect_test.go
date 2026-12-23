package autorizeimport

// CSV dialect handling (2026-12-22, wave 1B):
// semicolon/tab/pipe/full-width delimiters sniffed
// from the header, Excel sep= directives, UTF-16
// exports, CR-only line endings, trailing empty
// spreadsheet columns. The uncertain verdict must
// survive every dialect unchanged.

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16Bytes(s string, littleEndian bool) []byte {
	units := utf16.Encode([]rune(s))
	out := []byte{0xff, 0xfe}
	if !littleEndian {
		out = []byte{0xfe, 0xff}
	}
	for _, u := range units {
		if littleEndian {
			out = append(out, byte(u), byte(u>>8))
		} else {
			out = append(out, byte(u>>8), byte(u))
		}
	}
	return out
}

// The same verdict sheet in every dialect imports to
// byte-identical output, uncertain included.
func TestParseCSVDialectsEquivalent(t *testing.T) {
	rows := [][2]string{
		{"case-1", "Bypassed!"},
		{"case-2", "Is enforced!"},
		{"case-3", "Is enforced??"},
	}
	var reference []byte
	for name, delim := range map[string]string{
		"comma": ",", "semicolon": ";", "tab": "\t",
		"pipe": "|", "full-width comma": "，", "full-width semicolon": "；",
	} {
		var b strings.Builder
		b.WriteString("case_id" + delim + "method" + delim + "verdict\n")
		for _, r := range rows {
			b.WriteString(r[0] + delim + "GET" + delim + r[1] + "\n")
		}
		res, err := ParseCSV(strings.NewReader(b.String()))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if res.Map()["case-3"] != Indeterminate {
			t.Errorf("%s: uncertain verdict = %q, want indeterminate", name, res.Map()["case-3"])
		}
		raw, err := res.JSON()
		if err != nil {
			t.Fatal(err)
		}
		if reference == nil {
			reference = raw
		} else if string(raw) != string(reference) {
			t.Errorf("%s: JSON differs from comma dialect:\n%s\nvs\n%s", name, raw, reference)
		}
	}
}

// Delimiters inside data cells never flip the dialect:
// only the header is sniffed.
func TestParseCSVDialectHeaderOnlySniff(t *testing.T) {
	// Comma file whose URL/note cells carry semicolons,
	// tabs and pipes.
	res, err := ParseCSV(strings.NewReader(
		"case_id,url,note,verdict\n" +
			"case-1,https://lab.example/x?a=1;b=2,\"has\ttab and | pipe\",Bypassed!\n" +
			"case-2,https://lab.example/y,plain,Is enforced??\n"))
	if err != nil {
		t.Fatalf("comma file with dialect chars in data: %v", err)
	}
	if res.Map()["case-1"] != Positive || res.Map()["case-2"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}
	// Semicolon file whose quoted note carries commas
	// and semicolons.
	res, err = ParseCSV(strings.NewReader(
		"case_id;note;verdict\n" +
			"case-1;\"a, b; c\";Bypassed!\n" +
			"case-2;plain;Is enforced!\n"))
	if err != nil {
		t.Fatalf("semicolon file with quoted note: %v", err)
	}
	if res.Map()["case-1"] != Positive || res.Map()["case-2"] != Negative {
		t.Errorf("map = %v", res.Map())
	}
	// Header aliases work in TSV too (Burp table paste).
	res, err = ParseCSV(strings.NewReader(
		"Case ID\tEnforcement Status\ncase-1\tIs enforced??\n"))
	if err != nil {
		t.Fatalf("TSV header aliases: %v", err)
	}
	if res.Map()["case-1"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}
}

// Dialect refusals stay specific: credential columns
// and missing columns are named under the real
// dialect, and a header tied between two dialects is
// ambiguous, never guessed.
func TestParseCSVDialectRefusals(t *testing.T) {
	if _, err := ParseCSV(strings.NewReader(
		"case_id;verdict;authorization\ncase-1;Bypassed!;Bearer x\n")); !errors.Is(err, ErrCredentialField) {
		t.Errorf("semicolon credential column: err = %v, want ErrCredentialField", err)
	}
	if _, err := ParseCSV(strings.NewReader(
		"case_id\tverdict\tcookie\ncase-1\tBypassed!\tsession=x\n")); !errors.Is(err, ErrCredentialField) {
		t.Errorf("tab credential column: err = %v, want ErrCredentialField", err)
	}
	_, err := ParseCSV(strings.NewReader("case_id;note\ncase-1;hello\n"))
	if err == nil || !strings.Contains(err.Error(), "no verdict column in semicolon-delimited header") {
		t.Errorf("semicolon missing verdict: err = %v", err)
	}
	_, err = ParseCSV(strings.NewReader("note\tverdict\nhello\tBypassed!\n"))
	if err == nil || !strings.Contains(err.Error(), "no case_id column in tab-delimited header") {
		t.Errorf("tab missing id: err = %v", err)
	}
	// "case_id,note;verdict" reads as id-without-verdict
	// under comma and verdict-without-id under
	// semicolon: tied, refused as ambiguous.
	if _, err := ParseCSV(strings.NewReader(
		"case_id,note;verdict\ncase-1,x;Bypassed!\n")); !errors.Is(err, ErrAmbiguous) {
		t.Errorf("tied dialect header: err = %v, want ErrAmbiguous", err)
	}
}

// Excel sep= directives: declared dialect wins,
// unsupported values refuse, line numbers still match
// the file.
func TestParseCSVSepDirective(t *testing.T) {
	res, err := ParseCSV(strings.NewReader(
		"sep=;\ncase_id;verdict\ncase-1;Is enforced??\n"))
	if err != nil {
		t.Fatalf("sep=; : %v", err)
	}
	if res.Map()["case-1"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}
	res, err = ParseCSV(strings.NewReader(
		"sep=\\t\ncase_id\tverdict\ncase-1\tBypassed!\n"))
	if err != nil {
		t.Fatalf(`sep=\t literal: %v`, err)
	}
	if res.Map()["case-1"] != Positive {
		t.Errorf("map = %v", res.Map())
	}
	// Declared semicolon over comma data: the header
	// has no columns under the declared dialect.
	_, err = ParseCSV(strings.NewReader(
		"sep=;\ncase_id,verdict\ncase-1,Bypassed!\n"))
	if err == nil || !strings.Contains(err.Error(), "semicolon-delimited") {
		t.Errorf("sep=; over comma data: err = %v", err)
	}
	if _, err := ParseCSV(strings.NewReader(
		"sep=:\ncase_id:verdict\ncase-1:Bypassed!\n")); err == nil {
		t.Error("sep=: parsed, want refusal")
	}
	// Error line numbers count the directive line.
	_, err = ParseCSV(strings.NewReader(
		"sep=,\ncase_id,verdict\ncase-1,Bypassed?\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("sep= line numbering: err = %v, want line 3", err)
	}
}

// CR-only and CRLF endings parse as rows; a CR inside
// a quoted field is data, not a row break.
func TestParseCSVLineEndings(t *testing.T) {
	for name, in := range map[string]string{
		"cr only": "case_id,verdict\rcase-1,Bypassed!\rcase-2,Is enforced??\r",
		"crlf":    "case_id,verdict\r\ncase-1,Bypassed!\r\ncase-2,Is enforced??\r\n",
		"mixed":   "case_id,verdict\r\ncase-1,Bypassed!\rcase-2,Is enforced??\n",
		"quoted cr": "case_id,note,verdict\n" +
			"case-1,\"line one\rline two\",Bypassed!\ncase-2,plain,Is enforced??\n",
		"quoted crlf": "case_id,note,verdict\r\n" +
			"case-1,\"line one\r\nline two\",Bypassed!\r\ncase-2,plain,Is enforced??\r\n",
	} {
		res, err := ParseCSV(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if res.Map()["case-1"] != Positive || res.Map()["case-2"] != Indeterminate {
			t.Errorf("%s: map = %v", name, res.Map())
		}
	}
}

// UTF-16-with-BOM exports (Excel "Unicode Text" is
// UTF-16LE TSV) decode for CSV and JSON; UTF-32,
// lone surrogates, truncated and BOM-less UTF-16
// refuse instead of guessing.
func TestParseUTF16Exports(t *testing.T) {
	res, err := Parse(strings.NewReader(string(
		utf16Bytes("case_id\tverdict\ncase-1\tBypassed!\ncase-2\tIs enforced??\n", true))))
	if err != nil {
		t.Fatalf("UTF-16LE TSV: %v", err)
	}
	if res.Map()["case-2"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}
	res, err = ParseCSV(strings.NewReader(string(
		utf16Bytes("case_id,verdict\ncase-1,Is enforced!\n", false))))
	if err != nil {
		t.Fatalf("UTF-16BE CSV: %v", err)
	}
	if res.Map()["case-1"] != Negative {
		t.Errorf("map = %v", res.Map())
	}
	res, err = ParseJSON(strings.NewReader(string(
		utf16Bytes(`{"case-1":"Is enforced??"}`, true))))
	if err != nil {
		t.Fatalf("UTF-16LE JSON: %v", err)
	}
	if res.Map()["case-1"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}

	refusals := map[string][]byte{
		"utf32 le":       {0xff, 0xfe, 0, 0, 'a', 0, 0, 0},
		"utf32 be":       {0, 0, 0xfe, 0xff, 0, 0, 0, 'a'},
		"odd bytes":      {0xff, 0xfe, 'a'},
		"lone high":      {0xff, 0xfe, 0x00, 0xd8, 'a', 0},
		"lone low":       {0xff, 0xfe, 0x00, 0xdc, 'a', 0},
		"bom-less utf16": {'c', 0, 'a', 0, 's', 0, 'e', 0},
	}
	for name, raw := range refusals {
		if _, err := Parse(strings.NewReader(string(raw))); err == nil {
			t.Errorf("%s: parsed, want refusal", name)
		}
	}
}

// Trailing empty spreadsheet columns drop only while
// empty in every row; data there refuses. Spaced
// quoted cells parse.
func TestParseCSVTrailingEmptyColumns(t *testing.T) {
	res, err := ParseCSV(strings.NewReader(
		"case_id,verdict,,\ncase-1,Bypassed!,,\ncase-2,Is enforced??, ,\n"))
	if err != nil {
		t.Fatalf("trailing empty columns: %v", err)
	}
	if res.Map()["case-2"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}
	if _, err := ParseCSV(strings.NewReader(
		"case_id,verdict,\ncase-1,Bypassed!,surprise\n")); err == nil {
		t.Error("data in unnamed trailing column parsed, want refusal")
	}
	if _, err := ParseCSV(strings.NewReader(
		"case_id,verdict,\ncase-1,Bypassed!\n")); err == nil {
		t.Error("ragged row under trailing-empty header parsed, want refusal")
	}
	// A leading/middle empty header cell still refuses.
	if _, err := ParseCSV(strings.NewReader(
		"case_id,,verdict\ncase-1,x,Bypassed!\n")); err == nil {
		t.Error("middle empty header cell parsed, want refusal")
	}
	res, err = ParseCSV(strings.NewReader(
		"case_id, verdict\ncase-1, \"Is enforced??\"\ncase-2, \"Bypassed!\"\n"))
	if err != nil {
		t.Fatalf("spaced quoted cells: %v", err)
	}
	if res.Map()["case-1"] != Indeterminate || res.Map()["case-2"] != Positive {
		t.Errorf("map = %v", res.Map())
	}
}

// Empty and escaped-quote fields must not confuse
// line-ending normalisation: `""` is an empty field,
// not an opening quote swallowing the rest of the
// file.
func TestParseCSVQuotedFieldsLineEndings(t *testing.T) {
	for name, in := range map[string]string{
		"empty quoted crlf": "case_id,note,verdict\r\ncase-1,\"\",Bypassed!\r\ncase-2,\"\",Is enforced??\r\n",
		"empty quoted cr":   "case_id,note,verdict\rcase-1,\"\",Bypassed!\rcase-2,\"\",Is enforced??\r",
		"escaped quote cr":  "case_id,note,verdict\rcase-1,\"say \"\"hi\"\"\rthere\",Bypassed!\rcase-2,plain,Is enforced??\r",
		"empty quoted semi": "case_id;note;verdict\r\ncase-1;\"\";Bypassed!\r\ncase-2;\"\";Is enforced??\r\n",
		"spaced quoted cr":  "case_id,note,verdict\rcase-1, \"a\rb\",Bypassed!\rcase-2,plain,Is enforced??\r",
	} {
		res, err := ParseCSV(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if res.Map()["case-1"] != Positive || res.Map()["case-2"] != Indeterminate {
			t.Errorf("%s: map = %v", name, res.Map())
		}
	}
}
