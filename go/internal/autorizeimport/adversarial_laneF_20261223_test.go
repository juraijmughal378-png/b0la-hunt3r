package autorizeimport

// Adversarial review lane F (2026-12-23): credential
// columns hidden behind invisible/full-width field
// names, spreadsheet padding around verdicts, and
// seal tampering of every ground-truth field.

import (
	"errors"
	"strings"
	"testing"
)

// A credential column must refuse the file however its
// name is disguised: zero-width/bidi/soft-hyphen
// insertions, combining marks, long s, and full-width
// letters all used to slip past classifyField as an
// innocent extra column (CSV and JSON rows alike), and
// a ground-truth "tok\u200ben" key reported as merely
// unknown instead of credential-bearing.
func TestCredentialFieldNameDisguisesLaneF(t *testing.T) {
	disguised := []string{
		"author\u200bization", "tok\u200ben", "tok\u00aden",
		"tok\u202een", "toke\u0301n", "paſſword",
		"ｔｏｋｅｎ", "ａｕｔｈｏｒｉｚａｔｉｏｎ",
	}
	for _, name := range disguised {
		csvIn := "case_id,verdict," + name + "\ncase-1,Bypassed!,x\n"
		if _, err := ParseCSV(strings.NewReader(csvIn)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("CSV column %q: err = %v, want ErrCredentialField", name, err)
		}
		jsonIn := `[{"case_id":"case-1","verdict":"Bypassed!","` + name + `":"x"}]`
		if _, err := ParseJSON(strings.NewReader(jsonIn)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("JSON key %q: err = %v, want ErrCredentialField", name, err)
		}
		gtIn := `[{"case_id":"case-1","vulnerable":true,"` + name + `":"x"}]`
		if _, err := ParseGroundTruth(strings.NewReader(gtIn)); !errors.Is(err, ErrCredentialField) {
			t.Errorf("ground-truth key %q: err = %v, want ErrCredentialField", name, err)
		}
	}
}

// The same fold recognises legitimate disguised
// headers: full-width case_id/verdict (CJK-locale
// export, like the full-width verdict fold), NBSP and
// tab inside the header name, and full-width JSON row
// keys / ground-truth keys.
func TestDisguisedLegitHeadersLaneF(t *testing.T) {
	for name, in := range map[string]string{
		"full-width header": "ｃａｓｅ＿ｉｄ,ｖｅｒｄｉｃｔ\ncase-1,Is enforced??\n",
		"nbsp header":       "case\u00a0id,verdict\ncase-1,Bypassed!\n",
		"tab header":        "\"case\tid\",verdict\ncase-1,Bypassed!\n",
		"zw verdict header": "case_id,verd\u200bict\ncase-1,Bypassed!\n",
	} {
		res, err := ParseCSV(strings.NewReader(in))
		if err != nil || len(res.Verdicts) != 1 {
			t.Errorf("%s: err = %v res = %+v", name, err, res.Verdicts)
		}
	}
	res, err := ParseJSON(strings.NewReader(
		`[{"ｃａｓｅ＿ｉｄ":"case-1","ｖｅｒｄｉｃｔ":"Is enforced??"}]`))
	if err != nil || res.Map()["case-1"] != Indeterminate {
		t.Errorf("full-width row keys: err = %v res = %+v", err, res.Verdicts)
	}
	truth, err := ParseGroundTruth(strings.NewReader(
		`[{"ｃａｓｅ＿ｉｄ":"case-1","ｖｕｌｎｅｒａｂｌｅ":true}]`))
	if err != nil || len(truth) != 1 || !truth[0].Vulnerable {
		t.Errorf("full-width ground-truth keys: err = %v truth = %+v", err, truth)
	}
}

// Spreadsheet padding around a short verdict is export
// noise: the length cap applies to the normalised
// label. Quoted CSV cells and JSON strings with >64
// bytes of padding used to refuse, while the unquoted
// CSV form imported (the CSV reader trims leading
// space). A genuinely overlong label still refuses.
func TestPaddedVerdictLaneF(t *testing.T) {
	pad := strings.Repeat(" ", 80)
	for name, in := range map[string]string{
		"quoted csv": "case_id,verdict\ncase-1,\"" + pad + "Bypassed!\"\n",
		"json map":   `{"case-1":"` + pad + `Is enforced??"}`,
	} {
		res, err := Parse(strings.NewReader(in))
		if err != nil || len(res.Verdicts) != 1 {
			t.Errorf("%s: err = %v res = %+v", name, err, res.Verdicts)
		}
	}
	if label, _, err := NormaliseVerdict("Is" + pad + "enforced??"); err != nil || label != Indeterminate {
		t.Errorf("internal padding: label = %q err = %v", label, err)
	}
	if _, _, err := NormaliseVerdict(strings.Repeat("bypassed!", 10)); !errors.Is(err, ErrUnknownVerdict) {
		t.Errorf("overlong label: err = %v, want ErrUnknownVerdict", err)
	}
	if _, _, err := NormaliseVerdict(strings.Repeat(" ", MaxFieldBytes+1) + "Bypassed!"); err == nil {
		t.Error("raw verdict past field cap accepted")
	}
}

// Curly apostrophe hedges classify like straight ones.
func TestCurlyApostropheHedgeLaneF(t *testing.T) {
	if _, _, err := NormaliseVerdict("can’t tell"); !errors.Is(err, ErrAmbiguous) {
		t.Errorf("can’t tell: err = %v, want ErrAmbiguous", err)
	}
}

// Every ground-truth field is seal-covered: tampering
// the ID, the label, or the class, or adding/dropping
// a case, breaks verification.
func TestGroundTruthSealTamperEveryFieldLaneF(t *testing.T) {
	truth, err := GroundTruthFromManifest(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	seal, err := SealGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() []GroundTruth { return append([]GroundTruth(nil), truth...) }
	tampers := map[string]func([]GroundTruth) []GroundTruth{
		"id":    func(g []GroundTruth) []GroundTruth { g[0].CaseID = "renamed-1"; return g },
		"label": func(g []GroundTruth) []GroundTruth { g[0].Vulnerable = !g[0].Vulnerable; return g },
		"class": func(g []GroundTruth) []GroundTruth { g[0].Class = "read"; return g },
		"add":   func(g []GroundTruth) []GroundTruth { return append(g, GroundTruth{CaseID: "extra-1", Class: "read"}) },
		"drop":  func(g []GroundTruth) []GroundTruth { return g[:len(g)-1] },
		"no class": func(g []GroundTruth) []GroundTruth {
			for i := range g {
				g[i].Class = ""
			}
			return g
		},
	}
	for name, tamper := range tampers {
		if err := VerifyGroundTruthSeal(tamper(clone()), seal); !errors.Is(err, ErrSealMismatch) {
			t.Errorf("tamper %s: err = %v, want ErrSealMismatch", name, err)
		}
	}
}

// A manifest whose case IDs the importer cannot accept
// must fail at Validate/seal time, not after sealing
// when derivation is attempted.
func TestManifestIDCharsetAlignmentLaneF(t *testing.T) {
	m := validManifest()
	m.Cases[0].ID = "crAPI/read-1"
	if probs := m.Validate(); len(probs) == 0 {
		t.Fatal("manifest with slash ID validated clean")
	}
	if err := m.VerifySeal(m.SealHash()); err == nil {
		t.Error("manifest with slash ID verified its seal")
	}
	if _, err := GroundTruthFromManifest(m); err == nil {
		t.Error("ground truth derived from slash-ID manifest")
	}
	// And the aligned charset still derives cleanly.
	if _, err := GroundTruthFromManifest(validManifest()); err != nil {
		t.Errorf("valid manifest derivation: %v", err)
	}
}
