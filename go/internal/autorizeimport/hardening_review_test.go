package autorizeimport

// Second-pass reviewer hardening (2026-12-20, wave28):
// JSON map-shape case IDs that merely contain a
// credential word, credential field names that used
// to slip through as dropped extras, and hand-built
// Results rendering without validation.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// In the JSON map shape keys are case IDs, not field
// names. Cases about tokens/cookies/passwords are
// exactly the cases a benchmark contains; CSV and row
// JSON always accepted them, the map shape refused
// them as "credential-bearing fields".
func TestParseJSONMapCredentialNamedCases(t *testing.T) {
	in := `{"token-replay-1":"Bypassed!","cookie-scope-1":"Is enforced!",` +
		`"password-reset-1":"Is enforced??","authorization":"Bypassed!"}`
	res, err := ParseJSON(strings.NewReader(in))
	if err != nil {
		t.Fatalf("ParseJSON map with credential-named cases: %v", err)
	}
	m := res.Map()
	if m["token-replay-1"] != Positive || m["cookie-scope-1"] != Negative ||
		m["password-reset-1"] != Indeterminate || m["authorization"] != Positive {
		t.Errorf("map = %v", m)
	}
	// The value still has to be a verdict: a secret in
	// the value position is refused and not echoed.
	const secret = "FAKE-SECRET-VALUE-12345"
	_, err = ParseJSON(strings.NewReader(`{"token-replay-1":"` + secret + `"}`))
	if !errors.Is(err, ErrUnknownVerdict) {
		t.Errorf("secret-as-verdict err = %v, want ErrUnknownVerdict", err)
	}
	if err != nil && strings.Contains(err.Error(), secret) {
		t.Errorf("error echoes secret: %v", err)
	}
}

// A case literally named "verdicts"/"results" is
// ambiguous with the wrapper shape in map form; the
// row shape carries it unambiguously.
func TestParseJSONWrapperNamedCaseNeedsRowShape(t *testing.T) {
	if _, err := ParseJSON(strings.NewReader(`{"results":"Bypassed!"}`)); err == nil {
		t.Error("map shape with wrapper-named case parsed, want refusal")
	}
	res, err := ParseJSON(strings.NewReader(
		`[{"case_id":"results","verdict":"Bypassed!"},{"case_id":"verdicts","verdict":"Is enforced!"}]`))
	if err != nil {
		t.Fatalf("row shape with wrapper-named cases: %v", err)
	}
	if res.Map()["results"] != Positive || res.Map()["verdicts"] != Negative {
		t.Errorf("map = %v", res.Map())
	}
}

// Credential-bearing field names beyond the original
// vocabulary refuse the file in every shape, while
// innocent look-alikes ("author") stay dropped extras
// and the same words remain legitimate ground-truth
// class strata.
func TestCredentialFieldNameVariantsRefused(t *testing.T) {
	for _, col := range []string{
		"jwt", "x-csrf", "csrf_value", "xsrf", "pwd",
		"access_key", "signing_key", "auth_header",
		"session_data", "session_value", "passphrase",
		"passcode", "otp", "sid", "authz",
	} {
		in := "case_id,verdict," + col + "\ncase-1,Bypassed!,x\n"
		if _, err := ParseCSV(strings.NewReader(in)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("CSV column %q: err = %v, want ErrCredentialField", col, err)
		}
	}
	if _, err := ParseJSON(strings.NewReader(
		`[{"case_id":"case-1","verdict":"Bypassed!","jwt":"x"}]`)); !errors.Is(err, ErrCredentialField) {
		t.Errorf("JSON row jwt key: err = %v, want ErrCredentialField", err)
	}
	if _, err := ParseGroundTruth(strings.NewReader(
		`[{"case_id":"a","vulnerable":true,"jwt":"x"}]`)); !errors.Is(err, ErrCredentialField) {
		t.Errorf("ground-truth jwt key: err = %v, want ErrCredentialField", err)
	}
	// No auth-prefix false positives on extra columns.
	res, err := ParseCSV(strings.NewReader(
		"case_id,verdict,author,authority\ncase-1,Bypassed!,alice,lab\n"))
	if err != nil {
		t.Fatalf("author/authority extra columns: %v", err)
	}
	if res.Map()["case-1"] != Positive {
		t.Errorf("map = %v", res.Map())
	}
	// Class strata keep the words: they label the
	// vulnerability class, they do not carry a session.
	truth, err := ParseGroundTruth(strings.NewReader(
		`[{"case_id":"a","vulnerable":true,"class":"csrf"},` +
			`{"case_id":"b","vulnerable":false,"class":"jwt-none"},` +
			`{"case_id":"c","vulnerable":true,"class":"session-fixation"}]`))
	if err != nil {
		t.Fatalf("credential-word classes: %v", err)
	}
	if len(truth) != 3 {
		t.Errorf("truth = %+v", truth)
	}
}

// Rendering validates a hand-built Result exactly as
// scoring does: no spreadsheet formula cells, unknown
// labels, duplicates, or source/label disagreement
// reach CSV or JSON output.
func TestRenderHandBuiltResultValidated(t *testing.T) {
	bad := map[string]Result{
		"formula id":     {Verdicts: []Verdict{{CaseID: "=2+5", Label: Positive}}},
		"formula source": {Verdicts: []Verdict{{CaseID: "case-1", Label: Positive, Source: "=cmd"}}},
		"unknown label":  {Verdicts: []Verdict{{CaseID: "case-1", Label: "garbage"}}},
		"duplicate": {Verdicts: []Verdict{
			{CaseID: "case-1", Label: Positive}, {CaseID: "case-1", Label: Negative}}},
		"source disagrees": {Verdicts: []Verdict{
			{CaseID: "case-1", Label: Negative, Source: "Bypassed!"}}},
	}
	for name, res := range bad {
		if raw, err := res.CSV(); err == nil {
			t.Errorf("%s: CSV rendered %q, want refusal", name, raw)
		}
		if raw, err := res.JSON(); err == nil {
			t.Errorf("%s: JSON rendered %q, want refusal", name, raw)
		}
	}

	// A valid but unsorted hand-built result renders in
	// sorted order, without mutating the caller's slice.
	res := Result{Verdicts: []Verdict{
		{CaseID: "b-1", Label: Positive, Source: "Bypassed!"},
		{CaseID: "a-1", Label: Negative, Source: "Is enforced!"},
	}}
	rawCSV, err := res.CSV()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(rawCSV),
		"case_id,label,source\na-1,negative,Is enforced!\nb-1,positive,Bypassed!\n") {
		t.Errorf("CSV not sorted:\n%s", rawCSV)
	}
	rawJSON, err := res.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(string(rawJSON), `"a-1"`) > strings.Index(string(rawJSON), `"b-1"`) {
		t.Errorf("JSON not sorted:\n%s", rawJSON)
	}
	if res.Verdicts[0].CaseID != "b-1" {
		t.Errorf("rendering mutated caller slice: %+v", res.Verdicts)
	}

	// Empty renders as an empty list, never null.
	rawJSON, err = Result{}.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawJSON), `"verdicts": []`) {
		t.Errorf("empty JSON = %s, want verdicts []", rawJSON)
	}
	rawCSV, err = Result{}.CSV()
	if err != nil {
		t.Fatal(err)
	}
	if string(rawCSV) != "case_id,label,source\n" {
		t.Errorf("empty CSV = %q, want header only", rawCSV)
	}
}

// An unknown label must never fold into indeterminate
// (or any verdict) through CanonicalMap.
func TestCanonicalMapUnknownLabelNotIndeterminate(t *testing.T) {
	res := Result{Verdicts: []Verdict{
		{CaseID: "case-1", Label: "garbage"},
		{CaseID: "case-2", Label: Indeterminate},
	}}
	m := res.CanonicalMap()
	if m["case-1"] != "" {
		t.Errorf("canonical unknown label = %q, want empty", m["case-1"])
	}
	if m["case-2"] != "Is enforced??" {
		t.Errorf("canonical indeterminate = %q", m["case-2"])
	}
}

// Spreadsheet artefacts that carry no verdict loss are
// accepted and pinned: CRLF, spaced header/value
// cells, and blank lines (encoding/csv skips them, so
// a trailing blank line never refuses an export).
func TestParseCSVSpreadsheetArtefacts(t *testing.T) {
	for name, in := range map[string]string{
		"crlf":          "case_id,verdict\r\ncase-1,Bypassed!\r\ncase-2,Is enforced!\r\n",
		"spaced cells":  " case_id , verdict \n case-1 , Bypassed! \ncase-2,Is enforced!\n",
		"blank lines":   "case_id,verdict\ncase-1,Bypassed!\n\ncase-2,Is enforced!\n\n\n",
		"quoted source": "case_id,verdict\ncase-1,\"Is\nenforced!\"\ncase-2,Bypassed!\n",
	} {
		res, err := ParseCSV(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(res.Verdicts) != 2 || res.Map()["case-2"] == "" {
			t.Errorf("%s: verdicts = %+v", name, res.Verdicts)
		}
	}
}

// The verdict cap applies to JSON shapes too, not
// only CSV rows.
func TestParseJSONTooManyVerdicts(t *testing.T) {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i <= MaxVerdicts; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"case-%d":"Bypassed!"`, i)
	}
	b.WriteString("}")
	if _, err := ParseJSON(strings.NewReader(b.String())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
