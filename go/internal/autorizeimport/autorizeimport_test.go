package autorizeimport

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

func TestNormaliseVerdictVariants(t *testing.T) {
	cases := []struct{ raw, label string }{
		{"Bypassed!", Positive},
		{"bypassed", Positive},
		{"  BYPASSED!!  ", Positive},
		{"Bypassed.", Positive},
		{"Bypassed！", Positive}, // full-width !
		{"Is enforced!", Negative},
		{"is enforced", Negative},
		{"IS  ENFORCED!", Negative},
		{"enforced!", Negative},
		{"Not bypassed", Negative},
		{"not bypassed!", Negative},
		{"Is enforced??", Indeterminate},
		{"Is Enforced???", Indeterminate},
		{"is enforced?", Indeterminate},
		{"Is enforced????", Indeterminate},
		{"enforced??", Indeterminate},
		{"Is enforced？？", Indeterminate}, // full-width ?
		{"Is enforced ? ?", Indeterminate},
		{"Is enforced??", Indeterminate}, // NBSP
		{"confirmed", Positive},
		{"CONFIRMED", Positive},
		{"flagged", Positive},
		{"positive", Positive},
		{"not_confirmed", Negative},
		{"not-confirmed", Negative},
		{"negative", Negative},
		{"clean", Negative},
		{"inconclusive", Indeterminate},
		{"indeterminate", Indeterminate},
		{"uncertain", Indeterminate},
		{"positive", Positive},
		{"negative", Negative},
		{"indeterminate", Indeterminate},
	}
	for _, tc := range cases {
		label, canon, err := NormaliseVerdict(tc.raw)
		if err != nil {
			t.Errorf("NormaliseVerdict(%q): %v", tc.raw, err)
			continue
		}
		if label != tc.label {
			t.Errorf("NormaliseVerdict(%q) = %q, want %q", tc.raw, label, tc.label)
		}
		// Canonical spelling must round-trip through
		// benchmanifest to the same label.
		got, ok := benchmanifest.NormaliseLabel(canon)
		if !ok || got != label {
			t.Errorf("benchmanifest.NormaliseLabel(%q) = %q,%v, want %q", canon, got, ok, label)
		}
	}
}

func TestNormaliseVerdictRefusals(t *testing.T) {
	ambiguous := []string{
		"Bypassed?",
		"Is enforced?!",
		"Is enforced!?",
		"Not bypassed?",
		"maybe bypassed",
		"partially bypassed",
		"bypassed / is enforced",
		"Is enforced?????",
		"unclear",
	}
	for _, raw := range ambiguous {
		if _, _, err := NormaliseVerdict(raw); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("NormaliseVerdict(%q) err = %v, want ErrAmbiguous", raw, err)
		}
	}
	unknown := []string{
		"",
		"   ",
		"unknown",
		"n/a",
		"Is not enforced!",
		"not enforced",
		"200",
		"OK",
		"Bypassed&#33;",
		"Bypаssed!", // Cyrillic а homoglyph
		"enforced by WAF",
		strings.Repeat("bypassed", 20),
	}
	for _, raw := range unknown {
		if _, _, err := NormaliseVerdict(raw); !errors.Is(err, ErrUnknownVerdict) {
			t.Errorf("NormaliseVerdict(%q) err = %v, want ErrUnknownVerdict", raw, err)
		}
	}
}

func TestIndeterminateNeverCollapses(t *testing.T) {
	// The one distinction the benchmark depends on:
	// "Is enforced!" (negative) vs "Is enforced??"
	// (indeterminate) must never merge.
	neg, _, err := NormaliseVerdict("Is enforced!")
	if err != nil || neg != Negative {
		t.Fatalf("enforced! = %q, %v", neg, err)
	}
	ind, _, err := NormaliseVerdict("Is enforced??")
	if err != nil || ind != Indeterminate {
		t.Fatalf("enforced?? = %q, %v", ind, err)
	}
}

const sampleCSV = "case_id,method,url,verdict\n" +
	"sample-read-1,GET,https://lab.example/identity/api/v2/vehicle/1/location,Bypassed!\n" +
	"sample-delete-1,DELETE,https://lab.example/api/Addresss/1,Is Enforced???\n" +
	"sample-function-1,GET,https://lab.example/api/Users,bypassed\n"

func TestParseCSVSample(t *testing.T) {
	res, err := ParseCSV(strings.NewReader(sampleCSV))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Verdicts) != 3 {
		t.Fatalf("got %d verdicts", len(res.Verdicts))
	}
	// Sorted by case ID regardless of input order.
	wantOrder := []string{"sample-delete-1", "sample-function-1", "sample-read-1"}
	for i, id := range wantOrder {
		if res.Verdicts[i].CaseID != id {
			t.Errorf("verdict %d = %q, want %q", i, res.Verdicts[i].CaseID, id)
		}
	}
	m := res.Map()
	if m["sample-read-1"] != Positive || m["sample-delete-1"] != Indeterminate || m["sample-function-1"] != Positive {
		t.Errorf("map = %v", m)
	}
	if got := res.CanonicalMap()["sample-delete-1"]; got != "Is enforced??" {
		t.Errorf("canonical indeterminate = %q", got)
	}
	c := res.Counts()
	if c.Positive != 2 || c.Negative != 0 || c.Indeterminate != 1 {
		t.Errorf("counts = %+v", c)
	}
	// Source preserved for audit.
	for _, v := range res.Verdicts {
		if v.CaseID == "sample-delete-1" && v.Source != "Is Enforced???" {
			t.Errorf("source = %q", v.Source)
		}
	}
}

func TestParseCSVHeaderAliasesAndQuoting(t *testing.T) {
	in := "Case ID,Enforcement Status,note\n" +
		"case-1,\"Is enforced!\",\"note, with comma\"\n" +
		"case-2,Not bypassed,plain\n"
	res, err := ParseCSV(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if res.Map()["case-1"] != Negative || res.Map()["case-2"] != Negative {
		t.Errorf("map = %v", res.Map())
	}
}

func TestParseCSVRefusals(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want error // nil = any error
	}{
		{"empty", "", ErrEmpty},
		{"header only", "case_id,verdict\n", ErrEmpty},
		{"no id column", "url,verdict\nhttps://x,Bypassed!\n", nil},
		{"no verdict column", "case_id,url\ncase-1,https://x\n", nil},
		{"duplicate same verdict", "case_id,verdict\ncase-1,Bypassed!\ncase-1,Bypassed!\n", ErrDuplicate},
		{"duplicate conflicting", "case_id,verdict\ncase-1,Bypassed!\ncase-1,Is enforced!\n", ErrDuplicate},
		{"case-fold duplicate", "case_id,verdict\nCase-1,Bypassed!\ncase-1,Is enforced!\n", ErrAmbiguous},
		{"unknown verdict", "case_id,verdict\ncase-1,probably fine\n", nil},
		{"ambiguous verdict", "case_id,verdict\ncase-1,Bypassed?\n", ErrAmbiguous},
		{"empty verdict", "case_id,verdict\ncase-1,\n", ErrUnknownVerdict},
		{"empty id", "case_id,verdict\n,Bypassed!\n", ErrBadCaseID},
		{"url as id", "case_id,verdict\nhttps://lab.example/x?token=abc,Bypassed!\n", ErrBadCaseID},
		{"formula id", "case_id,verdict\n=cmd,Bypassed!\n", ErrBadCaseID},
		{"ragged row", "case_id,verdict,note\ncase-1,Bypassed!\n", nil},
		{"extra field row", "case_id,verdict\ncase-1,Bypassed!,surprise\n", nil},
		{"empty row", "case_id,verdict\n,,\n", nil},
		{"two verdict columns", "case_id,verdict,status\ncase-1,Bypassed!,200\n", nil},
		{"two id columns", "case_id,id,verdict\ncase-1,case-1,Bypassed!\n", nil},
		{"duplicate header", "case_id,verdict,note,note\ncase-1,Bypassed!,a,b\n", nil},
		{"empty header cell", "case_id,,verdict\ncase-1,x,Bypassed!\n", nil},
		{"credential column", "case_id,verdict,authorization\ncase-1,Bypassed!,Bearer x\n", ErrCredentialField},
		{"cookie column", "case_id,verdict,Cookie\ncase-1,Bypassed!,session=x\n", ErrCredentialField},
		{"token column", "case_id,verdict,access_token\ncase-1,Bypassed!,x\n", ErrCredentialField},
		{"semicolon delimited", "case_id;verdict\ncase-1;Bypassed!\n", nil},
		{"tab delimited", "case_id\tverdict\ncase-1\tBypassed!\n", nil},
		{"unclosed quote", "case_id,verdict\ncase-1,\"Bypassed!\n", nil},
		{"bare quote", "case_id,verdict\ncase-1,Byp\"assed!\n", nil},
		{"nul byte", "case_id,verdict\ncase-1,Bypassed!\x00\n", nil},
		{"invalid utf8", "case_id,verdict\ncase-1,Bypassed!\xff\n", nil},
		{"oversized field", "case_id,verdict,note\ncase-1,Bypassed!," + strings.Repeat("x", MaxFieldBytes+1) + "\n", nil},
		{"oversized id", "case_id,verdict\n" + strings.Repeat("a", MaxCaseIDLen+1) + ",Bypassed!\n", ErrBadCaseID},
	}
	for _, tc := range cases {
		_, err := ParseCSV(strings.NewReader(tc.in))
		if err == nil {
			t.Errorf("%s: parsed, want refusal", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestParseCSVTooManyRows(t *testing.T) {
	var b strings.Builder
	b.WriteString("case_id,verdict\n")
	for i := 0; i <= MaxVerdicts; i++ {
		fmt.Fprintf(&b, "case-%d,Bypassed!\n", i)
	}
	if _, err := ParseCSV(strings.NewReader(b.String())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestParseJSONShapes(t *testing.T) {
	shapes := map[string]string{
		"map":     `{"sample-read-1":"Bypassed!","sample-delete-1":"Is enforced??"}`,
		"rows":    `[{"case_id":"sample-read-1","verdict":"Bypassed!","method":"GET","url":"https://lab.example/x"},{"id":"sample-delete-1","status":"Is Enforced???"}]`,
		"wrapped": `{"verdicts":[{"case_id":"sample-read-1","verdict":"bypassed"},{"case_id":"sample-delete-1","verdict":"inconclusive"}]}`,
		"results": `{"results":[{"case_id":"sample-read-1","result":"Bypassed!"},{"case_id":"sample-delete-1","result":"Is enforced??"}]}`,
	}
	for name, in := range shapes {
		res, err := ParseJSON(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		m := res.Map()
		if m["sample-read-1"] != Positive || m["sample-delete-1"] != Indeterminate {
			t.Errorf("%s: map = %v", name, m)
		}
	}
}

func TestParseJSONRefusals(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty object", `{}`, ErrEmpty},
		{"empty array", `[]`, ErrEmpty},
		{"empty wrapped", `{"verdicts":[]}`, ErrEmpty},
		{"top string", `"Bypassed!"`, nil},
		{"top number", `42`, nil},
		{"trailing data", `{"case-1":"Bypassed!"} {"case-2":"Bypassed!"}`, nil},
		{"truncated", `{"case-1":"Bypassed!"`, nil},
		{"duplicate map key", `{"case-1":"Bypassed!","case-1":"Is enforced!"}`, nil},
		{"case-fold map key", `{"Case-1":"Bypassed!","case-1":"Is enforced!"}`, ErrDuplicate},
		{"separator map key", `{"case-1":"Bypassed!","case_1":"Is enforced!"}`, ErrDuplicate},
		{"numeric label", `{"case-1":200}`, nil},
		{"bool label", `{"case-1":true}`, nil},
		{"null label", `{"case-1":null}`, nil},
		{"nested label", `{"case-1":{"verdict":"Bypassed!"}}`, nil},
		{"unknown label", `{"case-1":"unknown"}`, ErrUnknownVerdict},
		{"bad id key", `{"https://lab.example/x":"Bypassed!"}`, ErrBadCaseID},
		{"row not object", `["case-1"]`, nil},
		{"row missing id", `[{"verdict":"Bypassed!"}]`, nil},
		{"row missing verdict", `[{"case_id":"case-1"}]`, nil},
		{"row numeric id", `[{"case_id":1,"verdict":"Bypassed!"}]`, nil},
		{"row duplicate key", `[{"case_id":"case-1","case_id":"case-1","verdict":"Bypassed!"}]`, nil},
		{"row two id aliases", `[{"case_id":"case-1","id":"case-1","verdict":"Bypassed!"}]`, nil},
		{"row two verdict aliases", `[{"case_id":"case-1","verdict":"Bypassed!","status":"Is enforced!"}]`, nil},
		{"row credential key", `[{"case_id":"case-1","verdict":"Bypassed!","authorization":"Bearer x"}]`, ErrCredentialField},
		{"row nested extra", `[{"case_id":"case-1","verdict":"Bypassed!","headers":{"a":"b"}}]`, nil},
		{"row duplicate case", `[{"case_id":"case-1","verdict":"Bypassed!"},{"case_id":"case-1","verdict":"Bypassed!"}]`, ErrDuplicate},
		{"wrapper not array", `{"verdicts":{"case-1":"Bypassed!"}}`, nil},
		{"wrapper mixed", `{"verdicts":[{"case_id":"case-1","verdict":"Bypassed!"}],"case-2":"Bypassed!"}`, nil},
		{"wrapper after entries", `{"case-2":"Bypassed!","verdicts":[]}`, nil},
		{"double wrapper", `{"verdicts":[],"results":[]}`, nil},
	}
	for _, tc := range cases {
		_, err := ParseJSON(strings.NewReader(tc.in))
		if err == nil {
			t.Errorf("%s: parsed, want refusal", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestParseSniffsFormat(t *testing.T) {
	for _, in := range []string{
		sampleCSV,
		`{"case-1":"Bypassed!"}`,
		`  [{"case_id":"case-1","verdict":"Bypassed!"}]`,
		"\xef\xbb\xbfcase_id,verdict\ncase-1,Bypassed!\n", // BOM CSV
		"\xef\xbb\xbf{\"case-1\":\"Bypassed!\"}",          // BOM JSON
	} {
		res, err := Parse(strings.NewReader(in))
		if err != nil {
			t.Errorf("Parse(%q...): %v", in[:min(20, len(in))], err)
			continue
		}
		if len(res.Verdicts) == 0 {
			t.Errorf("Parse(%q...): no verdicts", in[:min(20, len(in))])
		}
	}
	if _, err := Parse(strings.NewReader("  \n ")); !errors.Is(err, ErrEmpty) {
		t.Errorf("blank Parse err = %v, want ErrEmpty", err)
	}
}

func TestInputCapRefusesNotTruncates(t *testing.T) {
	big := "case_id,verdict,note\ncase-1,Bypassed!," + strings.Repeat("x", MaxInputBytes) + "\n"
	if _, err := ParseCSV(strings.NewReader(big)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

// Secrets pasted into the wrong place must not come
// back out: not in errors, not in rendered output.
func TestSecretsNeverEchoed(t *testing.T) {
	const secret = "s3cr3t-token-value-12345"
	inputs := []string{
		// secret in verdict column
		"case_id,verdict\ncase-1," + secret + "\n",
		// secret in URL column of a failing row
		"case_id,url,verdict\ncase-1,https://user:" + secret + "@lab.example/x?token=" + secret + ",Bypassed?\n",
		// secret as case ID
		"case_id,verdict\nhttps://lab.example/?token=" + secret + ",Bypassed!\n",
		// secret in credential column
		"case_id,verdict,authorization\ncase-1,Bypassed!,Bearer " + secret + "\n",
	}
	for _, in := range inputs {
		_, err := ParseCSV(strings.NewReader(in))
		if err == nil {
			t.Errorf("input with secret parsed: %q", in[:40])
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoes secret: %v", err)
		}
	}
	// Secret in an ignored URL column of a good row is
	// dropped, not stored.
	res, err := ParseCSV(strings.NewReader(
		"case_id,url,verdict\ncase-1,https://lab.example/x?token=" + secret + ",Bypassed!\n"))
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := res.JSON()
	if err != nil {
		t.Fatal(err)
	}
	rawCSV, err := res.CSV()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), secret) || strings.Contains(string(rawCSV), secret) {
		t.Error("rendered output contains dropped URL secret")
	}
	// JSON path likewise.
	_, err = ParseJSON(strings.NewReader(`[{"case_id":"case-1","verdict":"` + secret + `"}]`))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("JSON error = %v", err)
	}
}

func TestDeterministicOutput(t *testing.T) {
	a := "case_id,verdict\ncase-2,Is enforced!\ncase-1,Bypassed!\ncase-3,Is enforced??\n"
	b := "case_id,verdict\ncase-3,Is enforced??\ncase-1,Bypassed!\ncase-2,Is enforced!\n"
	resA, err := ParseCSV(strings.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	resB, err := ParseCSV(strings.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	jsonA, _ := resA.JSON()
	jsonB, _ := resB.JSON()
	if string(jsonA) != string(jsonB) {
		t.Errorf("JSON differs by input order:\n%s\n%s", jsonA, jsonB)
	}
	csvA, _ := resA.CSV()
	csvB, _ := resB.CSV()
	if string(csvA) != string(csvB) {
		t.Errorf("CSV differs by input order:\n%s\n%s", csvA, csvB)
	}
	if !strings.HasPrefix(string(csvA), "case_id,label,source\ncase-1,positive,Bypassed!\n") {
		t.Errorf("CSV shape:\n%s", csvA)
	}
	// Rendered CSV re-imports to the same labels.
	again, err := ParseCSV(strings.NewReader(string(csvA)))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(again.Map()) != fmt.Sprint(resA.Map()) {
		t.Errorf("round trip map = %v, want %v", again.Map(), resA.Map())
	}
}

func TestScoresAgainstBenchmanifest(t *testing.T) {
	// End-to-end: imported verdicts feed the sealed
	// manifest scorer without translation.
	vuln, safe := true, false
	m := benchmanifest.Manifest{
		Version:      "test-1",
		ProtocolHash: strings.Repeat("a", 64),
		SealedAt:     "2026-12-19T10:00:00+05:00",
		Cases: []benchmanifest.Case{
			{ID: "sample-read-1", Lab: "crapi", Method: "GET", EndpointTemplate: "/x/{id}", ObjectRef: "o1", Owner: "alice", Attacker: "bob", AccessType: "read", Vulnerable: &vuln},
			{ID: "sample-delete-1", Lab: "juice", Method: "DELETE", EndpointTemplate: "/y/{id}", ObjectRef: "o2", Owner: "alice", Attacker: "bob", AccessType: "delete", Vulnerable: &safe},
			{ID: "sample-function-1", Lab: "juice", Method: "GET", EndpointTemplate: "/z", ObjectRef: "o3", Owner: "admin", Attacker: "bob", AccessType: "function-level", Vulnerable: &vuln},
		},
	}
	res, err := ParseCSV(strings.NewReader(sampleCSV))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := m.ScoreExternal(res.Map())
	if err != nil {
		t.Fatal(err)
	}
	// read TP, function TP, delete indeterminate.
	if sc.TP != 2 || sc.Indeterminate != 1 || sc.FP != 0 || sc.Missing != 0 {
		t.Errorf("score = %+v", sc)
	}
	// Canonical map scores identically.
	sc2, err := m.ScoreExternal(res.CanonicalMap())
	if err != nil {
		t.Fatal(err)
	}
	if sc2.TP != sc.TP || sc2.Indeterminate != sc.Indeterminate {
		t.Errorf("canonical score = %+v vs %+v", sc2, sc)
	}
}

func TestSummary(t *testing.T) {
	res, err := ParseCSV(strings.NewReader(sampleCSV))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Summary(); got != "3 verdict(s): 2 positive, 0 negative, 1 indeterminate" {
		t.Errorf("summary = %q", got)
	}
}
