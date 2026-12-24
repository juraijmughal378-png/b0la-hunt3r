package autorizeimport

// Autorize harness improvement (2026-12-23):
// Windows-1252 CSV dialect + blank lines before an
// Excel sep= directive, and the protocol-§4 uncertain
// sensitivity rows. Preparation only — real Autorize
// has not been run (no Burp on this VM).

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Excel's Western-locale CSV is Windows-1252: smart
// quotes around verdicts, NBSP inside "Is enforced??",
// accented notes. It must import identically to the
// UTF-8 sheet, uncertain bucket intact.
func TestParseCSVWindows1252Dialect(t *testing.T) {
	cp1252 := "case_id;note;verdict\n" +
		"case-1;caf\xe9 \x93note\x94;\x93Bypassed!\x94\n" +
		"case-2;plain;Is\xa0enforced??\n" +
		"case-3;plain;\x91Is enforced!\x92\n"
	res, err := ParseCSV(strings.NewReader(cp1252))
	if err != nil {
		t.Fatalf("cp1252 sheet: %v", err)
	}
	if res.Map()["case-1"] != Positive ||
		res.Map()["case-2"] != Indeterminate ||
		res.Map()["case-3"] != Negative {
		t.Errorf("map = %v", res.Map())
	}
	// Same sheet in UTF-8 imports byte-identically.
	utf8Sheet := "case_id;note;verdict\n" +
		"case-1;café “note”;“Bypassed!”\n" +
		"case-2;plain;Is\u00a0enforced??\n" +
		"case-3;plain;‘Is enforced!’\n"
	res2, err := ParseCSV(strings.NewReader(utf8Sheet))
	if err != nil {
		t.Fatalf("utf8 sheet: %v", err)
	}
	a, _ := res.JSON()
	b, _ := res2.JSON()
	if string(a) != string(b) {
		t.Errorf("cp1252 vs utf8 JSON differ:\n%s\nvs\n%s", a, b)
	}
	// Parse (format sniff) takes the CSV path too.
	if _, err := Parse(strings.NewReader(cp1252)); err != nil {
		t.Errorf("Parse cp1252: %v", err)
	}
	// Undefined cp1252 bytes refuse, never guess.
	if _, err := ParseCSV(strings.NewReader(
		"case_id,note,verdict\ncase-1,bad\x81note,Bypassed!\n")); err == nil ||
		!strings.Contains(err.Error(), "Windows-1252") {
		t.Errorf("undefined cp1252 byte: err = %v", err)
	}
	// Transcoding never hides a credential column.
	if _, err := ParseCSV(strings.NewReader(
		"case_id,note,verdict,authorization\ncase-1,caf\xe9,Bypassed!,Bearer x\n")); !errors.Is(err, ErrCredentialField) {
		t.Errorf("cp1252 credential column: err = %v, want ErrCredentialField", err)
	}
	// JSON and sealed ground truth stay strict UTF-8:
	// cp1252 bytes there refuse, they do not transcode.
	if _, err := Parse(strings.NewReader(
		"{\"case-1\":\"\x93Bypassed!\x94\"}")); err == nil {
		t.Error("cp1252 JSON parsed, want refusal")
	}
	if _, err := ParseJSON(strings.NewReader(
		"{\"case-1\":\"\x93Bypassed!\x94\"}")); err == nil {
		t.Error("cp1252 ParseJSON parsed, want refusal")
	}
	if _, err := ParseGroundTruth(strings.NewReader(
		"[{\"case_id\":\"case-1\",\"vulnerable\":true,\"class\":\"caf\xe9\"}]")); err == nil {
		t.Error("cp1252 ground truth parsed, want refusal")
	}
}

// Leading blank lines before sep= are skipped, line
// numbers still count them, and an unsupported
// directive after blanks still refuses.
func TestParseCSVSepDirectiveAfterBlankLines(t *testing.T) {
	res, err := ParseCSV(strings.NewReader(
		"\n  \nsep=;\ncase_id;verdict\ncase-1;Is enforced??\n"))
	if err != nil {
		t.Fatalf("sep after blanks: %v", err)
	}
	if res.Map()["case-1"] != Indeterminate {
		t.Errorf("map = %v", res.Map())
	}
	_, err = ParseCSV(strings.NewReader(
		"\nsep=,\ncase_id,verdict\ncase-1,Bypassed?\n"))
	if err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Errorf("sep-after-blank line numbering: err = %v, want line 4", err)
	}
	if _, err := ParseCSV(strings.NewReader(
		"\nsep=:\ncase_id:verdict\ncase-1:Bypassed!\n")); err == nil {
		t.Error("unsupported sep after blank parsed, want refusal")
	}
	// Blank lines without a directive keep exact line
	// numbers too.
	_, err = ParseCSV(strings.NewReader(
		"\ncase_id,verdict\ncase-1,Bypassed?\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("blank-line numbering: err = %v, want line 3", err)
	}
}

// Protocol §4: primary uncertain = triage flag;
// sensitivity = excluded and as-negative. All three
// rows ship with every score, missing stays missing.
func TestScoreUncertainSensitivityRows(t *testing.T) {
	truth := []GroundTruth{
		{CaseID: "v1", Vulnerable: true}, {CaseID: "v2", Vulnerable: true},
		{CaseID: "v3", Vulnerable: true}, {CaseID: "v4", Vulnerable: true},
		{CaseID: "s1"}, {CaseID: "s2"}, {CaseID: "s3"}, {CaseID: "s4"},
	}
	res := Result{Verdicts: []Verdict{
		{CaseID: "v1", Label: Positive}, {CaseID: "v2", Label: Positive},
		{CaseID: "v3", Label: Negative}, {CaseID: "v4", Label: Indeterminate},
		{CaseID: "s1", Label: Positive}, {CaseID: "s2", Label: Negative},
		{CaseID: "s3", Label: Indeterminate},
		// s4 missing in every row.
	}}
	s, err := ScoreVerdicts(res, truth)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.UncertainSensitivity) != 3 {
		t.Fatalf("sensitivity rows = %d, want 3", len(s.UncertainSensitivity))
	}
	triage, excluded, asNeg := s.UncertainSensitivity[0],
		s.UncertainSensitivity[1], s.UncertainSensitivity[2]
	if triage.Treatment != "triage_flag" || excluded.Treatment != "excluded" ||
		asNeg.Treatment != "as_negative" {
		t.Fatalf("treatments = %q/%q/%q", triage.Treatment,
			excluded.Treatment, asNeg.Treatment)
	}
	// Primary counts unchanged; queue includes uncertain.
	if triage.TP != 2 || triage.FP != 1 || triage.TN != 1 || triage.FN != 1 ||
		triage.Uncertain != 2 || triage.TriageFlags != 5 {
		t.Errorf("triage row = %+v", triage)
	}
	approx(t, "triage precision", triage.Precision, 2.0/3)
	approx(t, "triage recall", triage.Recall, 0.5)
	approx(t, "triage flags/tp", triage.FlagsPerTP, 2.5)
	// Excluded: recall over decided vulnerable only.
	if excluded.Uncertain != 0 || excluded.TriageFlags != 3 {
		t.Errorf("excluded row = %+v", excluded)
	}
	approx(t, "excluded recall", excluded.Recall, 2.0/3)
	approx(t, "excluded f1", excluded.F1, 2.0/3)
	approx(t, "excluded flags/tp", excluded.FlagsPerTP, 1.5)
	// As-negative: uncertain folds to TN/FN, recall
	// stays the honest 2/4.
	if asNeg.TN != 2 || asNeg.FN != 2 || asNeg.Uncertain != 0 {
		t.Errorf("as_negative row = %+v", asNeg)
	}
	approx(t, "as_negative recall", asNeg.Recall, 0.5)
	// Precision identical across rows by construction.
	for _, r := range s.UncertainSensitivity {
		approx(t, r.Treatment+" precision", r.Precision, 2.0/3)
	}
	// JSON carries the rows; Markdown labels primary.
	raw, err := json.Marshal(s)
	if err != nil || !strings.Contains(string(raw), `"uncertain_sensitivity"`) ||
		!strings.Contains(string(raw), `"triage_flag"`) {
		t.Errorf("score JSON missing sensitivity: err=%v %s", err, raw)
	}
	md := s.Markdown()
	for _, want := range []string{
		"Uncertain sensitivity (protocol §4)", "| triage_flag |",
		"| excluded |", "| as_negative |",
		"do not pick the headline treatment after seeing the numbers",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

// Undefined stays undefined in sensitivity rows:
// no TP means flags-per-TP is nil, not infinite; an
// all-wrong positive claim still scores F1 exactly 0.
func TestScoreUncertainSensitivityUndefined(t *testing.T) {
	s, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{
			{CaseID: "v1", Label: Indeterminate},
			{CaseID: "s1", Label: Negative},
		}},
		[]GroundTruth{{CaseID: "v1", Vulnerable: true}, {CaseID: "s1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.UncertainSensitivity {
		if r.FlagsPerTP != nil || r.Precision != nil || r.F1 != nil {
			t.Errorf("%s row = %+v, want nil flags/tp, precision, f1",
				r.Treatment, r)
		}
	}
	if s.UncertainSensitivity[1].Recall != nil {
		t.Errorf("excluded recall = %v, want nil (no decided vulnerable)",
			s.UncertainSensitivity[1].Recall)
	}
	approx(t, "as_negative recall", s.UncertainSensitivity[2].Recall, 0)

	s, err = ScoreVerdicts(
		Result{Verdicts: []Verdict{
			{CaseID: "s1", Label: Positive},
			{CaseID: "s2", Label: Indeterminate},
		}},
		[]GroundTruth{{CaseID: "s1"}, {CaseID: "s2"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.UncertainSensitivity {
		approx(t, r.Treatment+" precision", r.Precision, 0)
		approx(t, r.Treatment+" f1", r.F1, 0)
	}
}
