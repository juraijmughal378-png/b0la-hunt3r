package autorizeimport

// Review 2026-12-28 second pass (wave AF, lane 4):
// the credential-field vocabulary knew the US
// spelling "authorization" and "auth_header" but
// not "authorisation", "authentication", "x-auth"
// or "auth_key", so a column/key carrying session
// material under those names imported as a droppable
// extra instead of refusing the file, in every
// shape. They belong in the field-name-only list:
// as ground-truth class strata ("authentication-
// bypass") the same words stay legitimate.

import (
	"errors"
	"strings"
	"testing"
)

func TestReview20261228bCredentialFieldSpellings(t *testing.T) {
	for _, col := range []string{
		"authorisation", "authentication", "x-auth", "auth_key",
		"Authorisation", "auth-key",
	} {
		in := "case_id,verdict," + col + "\ncase-1,Bypassed!,x\n"
		if _, err := ParseCSV(strings.NewReader(in)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("CSV column %q: err = %v, want ErrCredentialField", col, err)
		}
		row := `[{"case_id":"case-1","verdict":"Bypassed!","` + col + `":"x"}]`
		if _, err := ParseJSON(strings.NewReader(row)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("JSON row key %q: err = %v, want ErrCredentialField", col, err)
		}
		gt := `[{"case_id":"a","vulnerable":true,"` + col + `":"x"}]`
		if _, err := ParseGroundTruth(strings.NewReader(gt)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("ground-truth key %q: err = %v, want ErrCredentialField", col, err)
		}
	}
	// Positive controls: innocent auth-look-alikes stay
	// droppable extras, and the words stay legitimate
	// class strata.
	res, err := ParseCSV(strings.NewReader(
		"case_id,verdict,author,authority\ncase-1,Bypassed!,alice,lab\n"))
	if err != nil || res.Map()["case-1"] != Positive {
		t.Errorf("author/authority extras refused: err=%v map=%v", err, res.Map())
	}
	truth, err := ParseGroundTruth(strings.NewReader(
		`[{"case_id":"a","vulnerable":true,"class":"authentication-bypass"},` +
			`{"case_id":"b","vulnerable":false,"class":"authorisation"}]`))
	if err != nil || len(truth) != 2 {
		t.Errorf("credential-word classes refused: err=%v truth=%+v", err, truth)
	}
}
