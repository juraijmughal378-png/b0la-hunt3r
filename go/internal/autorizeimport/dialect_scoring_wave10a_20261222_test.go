package autorizeimport

// Dialect/scoring hardening (2026-12-22, wave10A):
// sep= declarations that carry a literal tab or
// spaced "=", session-cookie column names that used
// to slip through as dropped extras, hand-built
// BenchmarkScore Markdown injection / non-finite
// metrics, and scoring boundary/property pins.
// Uncertain stays neither correct nor an FP in
// every case below.

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

// A declared tab may arrive as the literal tab
// character (bare, spaced, or quoted), not only the
// `\t` spelling; TrimSpace'ing the directive line
// used to erase it and refuse a declared TSV export
// as an unsupported empty value. Spaced "=" is the
// same explicit declaration hand-edited.
func TestParseCSVSepDirectiveWave10A(t *testing.T) {
	for name, in := range map[string]string{
		"literal tab":      "sep=\t\ncase_id\tverdict\ncase-1\tIs enforced??\n",
		"spaced tab":       "sep= \t \ncase_id\tverdict\ncase-1\tIs enforced??\n",
		"quoted tab":       "sep=\"\t\"\ncase_id\tverdict\ncase-1\tIs enforced??\n",
		"spaced equals":    "sep = ;\ncase_id;verdict\ncase-1;Is enforced??\n",
		"upper spaced":     "SEP =|\ncase_id|verdict\ncase-1|Is enforced??\n",
		"trailing tab":     "sep=;\t\ncase_id;verdict\ncase-1;Is enforced??\n",
		"full-width decl":  "sep=，\ncase_id，verdict\ncase-1，Is enforced??\n",
		"cr only":          "sep=;\rcase_id;verdict\rcase-1;Is enforced??\r",
		"quoted semicolon": "sep=\";\"\ncase_id;verdict\ncase-1;Is enforced??\n",
	} {
		res, err := ParseCSV(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if res.Map()["case-1"] != Indeterminate {
			t.Errorf("%s: map = %v, want indeterminate", name, res.Map())
		}
	}
	// UTF-16 export carrying a sep= directive.
	res, err := Parse(strings.NewReader(string(
		utf16Bytes("sep=;\ncase_id;verdict\ncase-1;Is enforced??\n", true))))
	if err != nil || res.Map()["case-1"] != Indeterminate {
		t.Errorf("UTF-16 sep=: err=%v map=%v", err, res.Map())
	}
	// Two tabs / junk values stay unsupported, and the
	// refusal names every accepted family.
	for _, in := range []string{
		"sep=\t\t\ncase_id\tverdict\ncase-1\tBypassed!\n",
		"sep=;x\ncase_id;verdict\ncase-1;Bypassed!\n",
		"sep =\ncase_id,verdict\ncase-1,Bypassed!\n",
	} {
		_, err := ParseCSV(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), "unsupported sep=") ||
			!strings.Contains(err.Error(), "full-width") {
			t.Errorf("%q: err = %v, want unsupported sep= naming full-width", in, err)
		}
	}
	// A declaration wins over a header that would tie
	// under sniffing: the refusal is the specific
	// missing-column error under the declared dialect,
	// not ErrAmbiguous.
	_, err = ParseCSV(strings.NewReader(
		"sep=,\ncase_id,note;verdict\ncase-1,x;Bypassed!\n"))
	if err == nil || errors.Is(err, ErrAmbiguous) ||
		!strings.Contains(err.Error(), "no verdict column in comma-delimited header") {
		t.Errorf("declared over tie: err = %v", err)
	}
	// A header merely starting with the letters sep
	// is not a directive.
	res, err = ParseCSV(strings.NewReader(
		"separator,case_id,verdict\nx,case-1,Bypassed!\n"))
	if err != nil || res.Map()["case-1"] != Positive {
		t.Errorf("separator column: err=%v map=%v", err, res.Map())
	}
}

// Quoted notes carrying a bare CR (and the dialect's
// own delimiter) survive every dialect: the CR is
// data, the row still ends at the real line ending,
// and the uncertain verdict is unchanged.
func TestParseCSVQuotedCRAllDialectsWave10A(t *testing.T) {
	for name, delim := range map[string]string{
		"comma": ",", "semicolon": ";", "tab": "\t",
		"pipe": "|", "full-width comma": "，", "full-width semicolon": "；",
	} {
		in := "case_id" + delim + "note" + delim + "verdict\r" +
			"case-1" + delim + "\"a\rb" + delim + "c\"" + delim + "Bypassed!\r" +
			"case-2" + delim + "plain" + delim + "Is enforced??\r"
		res, err := ParseCSV(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s quoted CR: %v", name, err)
			continue
		}
		if res.Map()["case-1"] != Positive || res.Map()["case-2"] != Indeterminate {
			t.Errorf("%s quoted CR: map = %v", name, res.Map())
		}
	}
	// Missing-column refusals name full-width dialects.
	_, err := ParseCSV(strings.NewReader("case_id，note\ncase-1，hello\n"))
	if err == nil || !strings.Contains(err.Error(), "no verdict column in full-width comma-delimited header") {
		t.Errorf("full-width comma missing verdict: err = %v", err)
	}
	_, err = ParseCSV(strings.NewReader("note；verdict\nhello；Bypassed!\n"))
	if err == nil || !strings.Contains(err.Error(), "no case_id column in full-width semicolon-delimited header") {
		t.Errorf("full-width semicolon missing id: err = %v", err)
	}
}

// Session-cookie column names real stacks export
// refuse the file in every dialect/shape, while the
// same words stay legitimate ground-truth class
// strata (field-only check) and innocent extras pass.
func TestCredentialSessionCookieNamesWave10A(t *testing.T) {
	for _, col := range []string{
		"connect.sid", "PHPSESSID", "JSESSIONID",
		"ASP.NET_SessionId", "session_id2", "sessid",
		"totp", "totp_code",
	} {
		for _, in := range []string{
			"case_id,verdict," + col + "\ncase-1,Bypassed!,x\n",
			"case_id;verdict;" + col + "\ncase-1;Bypassed!;x\n",
			"case_id\tverdict\t" + col + "\ncase-1\tBypassed!\tx\n",
		} {
			if _, err := ParseCSV(strings.NewReader(in)); !errors.Is(err, ErrCredentialField) {
				t.Errorf("column %q in %q: err = %v, want ErrCredentialField", col, in, err)
			}
		}
		if _, err := ParseJSON(strings.NewReader(
			`[{"case_id":"case-1","verdict":"Bypassed!","` + col + `":"x"}]`)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("JSON row key %q: err = %v, want ErrCredentialField", col, err)
		}
	}
	// Class strata keep the words.
	truth, err := ParseGroundTruth(strings.NewReader(
		`[{"case_id":"a","vulnerable":true,"class":"sessionid-fixation"},` +
			`{"case_id":"b","vulnerable":false,"class":"totp-bypass"}]`))
	if err != nil || len(truth) != 2 {
		t.Errorf("session/totp classes: err=%v truth=%+v", err, truth)
	}
	// Innocent look-alikes stay dropped extras.
	res, err := ParseCSV(strings.NewReader(
		"case_id,verdict,author,consider,session_note\ncase-1,Bypassed!,alice,x,y\n"))
	if err != nil || res.Map()["case-1"] != Positive {
		t.Errorf("innocent extras: err=%v map=%v", err, res.Map())
	}
}

// A hand-built BenchmarkScore cannot inject Markdown
// structure or print NaN/Inf as a measured metric;
// scored output (strict-charset classes/IDs) is
// unchanged, NoClass included.
func TestScoreMarkdownHandBuiltHardeningWave10A(t *testing.T) {
	nan, inf := math.NaN(), math.Inf(1)
	s := BenchmarkScore{
		MissingIDs: []string{"a|b\n## forged", "<script>"},
		ExtraIDs:   []string{"x`y"},
	}
	s.Precision, s.Recall = &nan, &inf
	s.ByClass = []ClassScore{{Class: "evil|class\nrow"}}
	md := s.Markdown()
	for _, forged := range []string{"\n## forged", "| evil|class", "<script>", "NaN", "+Inf"} {
		if strings.Contains(md, forged) {
			t.Errorf("markdown contains forged/non-finite %q:\n%s", forged, md)
		}
	}
	for _, want := range []string{`evil\|class row`, `a\|b ## forged`, "&lt;script&gt;", "n/a (non-finite)"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing escaped %q:\n%s", want, md)
		}
	}
	// Scored reports keep their exact class/ID text.
	scored, err := ScoreVerdicts(
		verdicts("a", Positive),
		[]GroundTruth{
			{CaseID: "a", Vulnerable: true, Class: "read-bola"},
			{CaseID: "b", Vulnerable: false},
		})
	if err != nil {
		t.Fatal(err)
	}
	md = scored.Markdown()
	if !strings.Contains(md, "| read-bola |") || !strings.Contains(md, "| (no class) |") ||
		!strings.Contains(md, "Missing case IDs: b") {
		t.Errorf("scored markdown changed:\n%s", md)
	}
}

// Decided recall can be 1 while recall is 1/3:
// uncertain and missing vulnerable cases stay in
// recall's denominator, so the flattering number
// never stands alone.
func TestScoreDecidedRecallDoesNotFlatterWave10A(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Positive, "v2", Indeterminate, "s1", Negative),
		[]GroundTruth{
			{CaseID: "v1", Vulnerable: true},
			{CaseID: "v2", Vulnerable: true},
			{CaseID: "v3", Vulnerable: true}, // missing
			{CaseID: "s1", Vulnerable: false},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	approx(t, "decided recall", s.DecidedRecall, 1)
	approx(t, "recall", s.Recall, 1.0/3)
	approx(t, "precision", s.Precision, 1)
	approx(t, "F1", s.F1, 0.5)
	if s.UncertainVulnerable != 1 || s.MissingVulnerable != 1 || s.FN != 0 {
		t.Errorf("confusion = %+v", s.Confusion)
	}
}

// Scoring boundaries: class length cap, the NoClass
// sentinel cannot be authored as a real class,
// label/verdict caps, byte-order ID lists, and
// ground-truth alias/empty-class/UTF-16 shapes.
func TestScoreBoundariesWave10A(t *testing.T) {
	if _, err := ScoreVerdicts(Result{}, []GroundTruth{
		{CaseID: "v1", Vulnerable: true, Class: strings.Repeat("a", MaxClassLen)},
	}); err != nil {
		t.Errorf("class at cap: %v", err)
	}
	if _, err := ScoreVerdicts(Result{}, []GroundTruth{
		{CaseID: "v1", Vulnerable: true, Class: strings.Repeat("a", MaxClassLen+1)},
	}); err == nil {
		t.Error("class over cap scored, want refusal")
	}
	if _, err := ScoreVerdicts(Result{}, []GroundTruth{
		{CaseID: "v1", Vulnerable: true, Class: NoClass},
	}); err == nil {
		t.Error("authored NoClass sentinel scored, want refusal")
	}
	bigTruth := make([]GroundTruth, MaxGroundTruth+1)
	for i := range bigTruth {
		bigTruth[i] = GroundTruth{CaseID: fmt.Sprintf("case-%d", i), Vulnerable: i%2 == 0}
	}
	if _, err := ScoreVerdicts(Result{}, bigTruth); !errors.Is(err, ErrTooLarge) {
		t.Errorf("truth over cap: err = %v, want ErrTooLarge", err)
	}
	bigRes := Result{Verdicts: make([]Verdict, MaxVerdicts+1)}
	for i := range bigRes.Verdicts {
		bigRes.Verdicts[i] = Verdict{CaseID: fmt.Sprintf("case-%d", i), Label: Positive}
	}
	if _, err := ScoreVerdicts(bigRes, []GroundTruth{{CaseID: "case-0", Vulnerable: true}}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("verdicts over cap: err = %v, want ErrTooLarge", err)
	}
	// Missing/extra lists sort in byte order.
	s, err := ScoreVerdicts(
		verdicts("z9", Positive, "A9", Positive, "09", Indeterminate),
		[]GroundTruth{
			{CaseID: "a1", Vulnerable: true},
			{CaseID: "B1", Vulnerable: false},
			{CaseID: "10", Vulnerable: true},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if strings.Join(s.MissingIDs, ",") != "10,B1,a1" ||
		strings.Join(s.ExtraIDs, ",") != "09,A9,z9" {
		t.Errorf("missing/extra order = %v / %v, want byte order", s.MissingIDs, s.ExtraIDs)
	}
	// Ground-truth shapes: UTF-16 file, empty class =
	// no class (and omitted on marshal), alias keys
	// for one field are duplicates.
	truth, err := ParseGroundTruth(strings.NewReader(string(
		utf16Bytes(`[{"case_id":"a","vulnerable":true,"class":""}]`, true))))
	if err != nil || len(truth) != 1 || truth[0].Class != "" {
		t.Errorf("UTF-16 empty-class truth: err=%v truth=%+v", err, truth)
	}
	raw, err := MarshalGroundTruth(truth)
	if err != nil || strings.Contains(string(raw), `"class"`) {
		t.Errorf("marshal empty class: err=%v raw=%s", err, raw)
	}
	if _, err := ParseGroundTruth(strings.NewReader(
		`[{"case_id":"a","caseId":"b","vulnerable":true}]`)); err == nil {
		t.Error("alias duplicate keys parsed, want refusal")
	}
}

// Property pin over deterministic pseudo-random
// label sets: invariants hold, every defined metric
// lies in [0,1], F1 agrees with precision/recall,
// and per-class buckets (incl. splits) sum to the
// overall confusion.
func TestScorePropertyWave10A(t *testing.T) {
	labels := []string{Positive, Negative, Indeterminate}
	classes := []string{"read-bola", "soft-200", "shared-data", ""}
	state := uint32(0xB01A)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 200; trial++ {
		n := 1 + next(24)
		var truth []GroundTruth
		res := Result{}
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("case-%d", i)
			truth = append(truth, GroundTruth{
				CaseID: id, Vulnerable: next(2) == 0, Class: classes[next(len(classes))],
			})
			if next(4) != 0 { // 3/4 matched, 1/4 missing
				res.Verdicts = append(res.Verdicts, Verdict{CaseID: id, Label: labels[next(3)]})
			}
		}
		if next(2) == 0 {
			res.Verdicts = append(res.Verdicts, Verdict{CaseID: "extra-1", Label: labels[next(3)]})
		}
		s, err := ScoreVerdicts(res, truth)
		if err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}
		checkInvariants(t, s)
		for name, m := range map[string]*float64{
			"precision": s.Precision, "recall": s.Recall,
			"decided recall": s.DecidedRecall, "F1": s.F1,
			"specificity": s.Specificity, "accuracy": s.AccuracyDecided,
			"uncertain rate": s.UncertainRate, "coverage": s.Coverage,
		} {
			if m != nil && (*m < 0 || *m > 1 || math.IsNaN(*m)) {
				t.Errorf("trial %d: %s = %v, want in [0,1]", trial, name, *m)
			}
		}
		if s.Precision != nil && s.Recall != nil && s.F1 != nil &&
			*s.Precision+*s.Recall > 0 {
			want := 2 * *s.Precision * *s.Recall / (*s.Precision + *s.Recall)
			if math.Abs(*s.F1-want) > 1e-9 {
				t.Errorf("trial %d: F1 = %v, want %v", trial, *s.F1, want)
			}
		}
		var sum Confusion
		for _, cs := range s.ByClass {
			sum.TP += cs.TP
			sum.FP += cs.FP
			sum.TN += cs.TN
			sum.FN += cs.FN
			sum.Uncertain += cs.Uncertain
			sum.UncertainVulnerable += cs.UncertainVulnerable
			sum.UncertainSafe += cs.UncertainSafe
			sum.Missing += cs.Missing
			sum.MissingVulnerable += cs.MissingVulnerable
			sum.MissingSafe += cs.MissingSafe
			sum.Matched += cs.Matched
			sum.Total += cs.Total
			sum.Vulnerable += cs.Vulnerable
			sum.Safe += cs.Safe
		}
		if len(s.ByClass) > 0 && sum != s.Confusion {
			t.Errorf("trial %d: per-class sum %+v != overall %+v", trial, sum, s.Confusion)
		}
	}
}
