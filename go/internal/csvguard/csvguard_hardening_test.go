package csvguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-16 (Week-5 FP-killer): signed
// numbers in every spreadsheet spelling must not flag,
// formula shapes behind mixed whitespace/BOM/DDE pipes
// must, and a content-type parameter must not invent a
// CSV export. Bugs were confirmed failing before fixes.

func TestHardeningSignedNumbersNotFormula(t *testing.T) {
	for _, cell := range []string{
		"-5e-3", "+1e+5", "-1E-5", "+2.5e10", "-0.5e-2",
		"-1,000", "+1,000.50", "-12,345,678.90",
		"-5%", "+0.5%", "-.5", "+.5e2", "-5.",
		"\t-5e-3", " -1,000",
	} {
		if class, ok := formulaClass(cell); ok {
			t.Fatalf("formulaClass(%q) = (%q, true), want number", cell, class)
		}
	}
	// Arithmetic behind the sign still flags (true positives).
	for _, cell := range []string{"-5-3", "+5+3", "-5e-3+1", "-1,000+5"} {
		if _, ok := formulaClass(cell); !ok {
			t.Fatalf("formulaClass(%q) not flagged, want formula", cell)
		}
	}
}

func TestHardeningWhitespaceAndBOMPrefixes(t *testing.T) {
	cases := map[string]string{
		" \t=2+5":         "tab",
		"  \r=2+5":        "carriage-return",
		" \t\r +2+5":      "tab",
		"\ufeff=2+5":      "equals",
		"\ufeff\t=2+5":    "tab",
		" \ufeff=SUM(A1)": "equals",
	}
	for cell, want := range cases {
		class, ok := formulaClass(cell)
		if !ok || class != want {
			t.Fatalf("formulaClass(%q) = (%q, %v), want (%q, true)",
				cell, class, ok, want)
		}
	}
	// Whitespace/BOM before a plain number or word stays quiet.
	for _, cell := range []string{" \t-5", "\ufeffhello", "\ufeff-5", " \t@alice"} {
		if class, ok := formulaClass(cell); ok {
			t.Fatalf("formulaClass(%q) = (%q, true), want quiet", cell, class)
		}
	}
}

// Classic DDE and sheet-reference shapes stay flagged
// (true-positive pins beside the number exemptions).
func TestHardeningDDEPipeFormula(t *testing.T) {
	for _, cell := range []string{
		`=cmd|' /C calc'!A0`,
		`=Sheet1!A1`,
		`@SUM(A1)`,
	} {
		if _, ok := formulaClass(cell); !ok {
			t.Fatalf("formulaClass(%q) not flagged, want formula", cell)
		}
	}
}

// Escaped and lookalike cells must NOT flag: the apostrophe
// escape is the documented fix, and fullwidth operators are
// text to a spreadsheet, not formula leaders.
func TestHardeningEscapedAndFullwidthNotFormula(t *testing.T) {
	for _, cell := range []string{
		"'=2+5", "'@SUM(A1)", "'+2+5",
		"\uff1d2+5",     // fullwidth =
		"\uff0b2+5",     // fullwidth +
		"\uff20SUM(A1)", // fullwidth @
		"\u22122+5",     // unicode minus
		"= ", "@ ", "+ ", "- ",
	} {
		if class, ok := formulaClass(cell); ok {
			t.Fatalf("formulaClass(%q) = (%q, true), want quiet", cell, class)
		}
	}
}

// A content-type parameter mentioning text/csv does not make
// the response a CSV export; the essence decides. Semicolon-
// delimited exports (European Excel) are CSV too, and their
// formula cells must be seen.
func TestHardeningContentTypeEssenceAndSemicolon(t *testing.T) {
	mk := func(ct, body string) models.Exchange {
		ex := export("https://app.example.test/reports/download", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct},
		}
		return ex
	}
	for _, ct := range []string{
		"application/json; note=text/csv",
		"text/csvx",
		"text/plain; x=application/csv",
	} {
		// Single-line body: body-shape detection cannot fire,
		// so only a content-type false positive could flag.
		if entries := Analyze([]models.Exchange{mk(ct, "=2+5")}); len(entries) != 0 {
			t.Fatalf("ct %q entries = %+v, want none", ct, entries)
		}
	}
	for _, ct := range []string{
		"text/csv", "text/csv; charset=utf-8", "TEXT/CSV",
		"application/vnd.ms-excel", "text/comma-separated-values",
	} {
		entries := Analyze([]models.Exchange{mk(ct, "=2+5")})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
			t.Fatalf("ct %q entries = %+v, want formula cells", ct, entries)
		}
	}
	// Semicolon-delimited export with a formula cell.
	entries := Analyze([]models.Exchange{
		mk("text/csv", "name;note\nalice;=2+5\nbob;hello\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
		entries[0].Hits != 1 {
		t.Fatalf("semicolon export entries = %+v", entries)
	}
	// Semicolon export with signed numbers only stays quiet.
	entries = Analyze([]models.Exchange{
		mk("text/csv", "name;balance\nalice;-5e-3\nbob;-1,000\n"),
	})
	// Note: -1,000 inside a semicolon export is one cell.
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("semicolon clean export entries = %+v", entries)
	}
	// Comma export whose quoted text contains semicolons is
	// still comma-parsed (delimiter choice must not flip).
	entries = Analyze([]models.Exchange{
		mk("text/csv", "name,note\nalice,\"a;b;=2+5\"\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("quoted-semicolon export entries = %+v", entries)
	}
}

// Boundary/huge/encoding shapes: BOM at file start, CRLF,
// quoted embedded newline formula, huge clean export, and
// invalid UTF-8 must behave without panic or leakage.
func TestHardeningBoundaryShapes(t *testing.T) {
	// BOM before the first header cell, formula later.
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/x.csv",
			"\ufeffname,note\nalice,=2+5\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
		t.Fatalf("BOM export entries = %+v", entries)
	}
	// Formula as the very first cell behind the BOM.
	entries = Analyze([]models.Exchange{
		export("https://app.example.test/x.csv", "\ufeff=2+5,note\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
		t.Fatalf("BOM first-cell entries = %+v", entries)
	}
	// Quoted cell with an embedded newline then formula text
	// on the second line is one cell starting with text.
	entries = Analyze([]models.Exchange{
		export("https://app.example.test/x.csv",
			"name,note\nalice,\"hello\n=2+5\"\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("embedded-newline entries = %+v", entries)
	}
	// Huge clean export: bounded, quiet, no leak in Detail.
	huge := "name,note\n" + strings.Repeat("alice,hello\n", 40000)
	entries = Analyze([]models.Exchange{
		export("https://app.example.test/x.csv", huge),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("huge export entries = %+v", entries)
	}
	// Invalid UTF-8 and NULs do not panic.
	_ = Analyze([]models.Exchange{
		export("https://app.example.test/x.csv", "a,b\n\x00\xff,=2+5\n"),
	})
}
