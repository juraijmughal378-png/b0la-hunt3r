package matrixreport

import "testing"

// Lane AY wave7 2026-12-30: duplicate JSON keys.
// ParseRows used plain json.Unmarshal, so Go silently
// kept the last duplicate and matched keys
// case-insensitively: [{"reportable":false,
// "reportable":true,...}] (or "Reportable") rendered a
// finding a strict reader of the same bytes would not
// see. Sibling strict parsers (proofcontract.Parse,
// calibrate) refuse duplicate and case-variant keys;
// ParseRows now does the same. Failing-first.
func TestLaneAYParseRowsRejectsDuplicateKeys(t *testing.T) {
	bad := map[string]string{
		"exact duplicate":      `[{"name":"a","verdict":"NOT_CONFIRMED","reportable":false,"reportable":true}]`,
		"escaped duplicate":    `[{"name":"a","verdict":"NOT_CONFIRMED","reportable":false,"reportabl\u0065":true}]`,
		"case-variant dup":     `[{"name":"a","verdict":"NOT_CONFIRMED","reportable":false,"Reportable":true}]`,
		"sole case-variant":    `[{"name":"a","verdict":"CONFIRMED","Reportable":true}]`,
		"sole upper variant":   `[{"name":"a","VERDICT":"CONFIRMED","reportable":true}]`,
		"long-s variant":       "[{\"name\":\"a\",\"verdict\":\"CONFIRMED\",\"acce\u017fsed_as\":\"victim\"}]",
		"unknown dup":          `[{"name":"a","future_field":1,"future_field":2}]`,
		"unknown case dup":     `[{"name":"a","future_field":1,"Future_Field":2}]`,
		"nested unknown dup":   `[{"name":"a","meta":{"x":1,"x":2}}]`,
		"second row duplicate": `[{"name":"a"},{"name":"b","name":"c"}]`,
	}
	for name, raw := range bad {
		rows, err := ParseRows([]byte(raw))
		if err == nil {
			t.Errorf("%s: ParseRows accepted, rows=%+v", name, rows)
		}
		if rows != nil {
			t.Errorf("%s: rows=%+v on error, want nil (no partial result)", name, rows)
		}
	}
}

// Positive controls: canonical keys, a distinct unknown
// (future) field, the same key in different row objects,
// and an escape-spelled canonical key all still parse.
func TestLaneAYParseRowsDuplicateKeyControls(t *testing.T) {
	raw := `[{"name":"a","method":"GET","verdict":"CONFIRMED",` +
		`"class":"object_read","reportable":true,` +
		`"cleanup_verified":true,"detail":"d","duration_ms":1,` +
		`"future_field":{"x":1},"meta":{"name":"nested"}},` +
		`{"name":"b","method":"DELETE","verdict":"NOT_CONFIRMED",` +
		`"reportabl\u0065":false,"cleanup_verified":false,` +
		`"detail":"","duration_ms":2}]`
	rows, err := ParseRows([]byte(raw))
	if err != nil {
		t.Fatalf("canonical rows refused: %v", err)
	}
	if len(rows) != 2 || !rows[0].Reportable || rows[1].Reportable ||
		rows[0].Name != "a" || rows[1].Name != "b" {
		t.Errorf("rows parsed wrong: %+v", rows)
	}
	for _, empty := range []string{`[]`, `null`} {
		rows, err := ParseRows([]byte(empty))
		if err != nil || rows == nil || len(rows) != 0 {
			t.Errorf("ParseRows(%s) = %#v, %v; want empty non-nil", empty, rows, err)
		}
	}
}
