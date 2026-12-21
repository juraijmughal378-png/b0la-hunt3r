package csvguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41 CU reviewer second pass: a UTF-8 BOM blinded
// shape recognition, a leading blank line flipped a
// semicolon export to comma parsing, BOM-less UTF-16
// exports were unread, BOM/zero-width padding around the
// text/csv essence and a .tsv path were unrecognised,
// common header punctuation blinded shape detection,
// LF/VT/FF formula prefixes and bare @A1 slipped through,
// and European/accounting numbers flagged as formulas.
// Each was confirmed failing before the fix.

func TestWave41CUBOMAndBlankLineExports(t *testing.T) {
	// Shape-only UTF-8 BOM export.
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/download",
			"\ufeffname,note\nalice,=2+5\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
		t.Fatalf("utf8 bom shape entries = %+v", entries)
	}
	// Leading blank line(s) before a semicolon export.
	for _, body := range []string{
		"\nname;note\nalice;=2+5\n",
		"\r\n\r\nname;note\nalice;=2+5\n",
	} {
		ex := export("https://app.example.test/download", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/csv"},
		}
		entries = Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			entries[0].Hits != 1 {
			t.Fatalf("blank-line semicolon %q entries = %+v", body, entries)
		}
	}
}

func TestWave41CUUTF16NoBOMExport(t *testing.T) {
	encode := func(s string, littleEndian bool) string {
		var b strings.Builder
		for _, r := range s {
			if littleEndian {
				b.WriteByte(byte(r))
				b.WriteByte(byte(r >> 8))
			} else {
				b.WriteByte(byte(r >> 8))
				b.WriteByte(byte(r))
			}
		}
		return b.String()
	}
	for _, le := range []bool{true, false} {
		body := encode("name,note\nalice,=2+5\n", le)
		for _, url := range []string{
			"https://app.example.test/x.csv",
			"https://app.example.test/download",
		} {
			entries := Analyze([]models.Exchange{export(url, body)})
			if len(entries) != 1 ||
				entries[0].Verdict != VerdictFormulaCells {
				t.Fatalf("utf16-nobom le=%v url=%s entries = %+v",
					le, url, entries)
			}
		}
	}
}

func TestWave41CUContentTypePaddingAndTSVPath(t *testing.T) {
	for _, ct := range []string{
		"\ufefftext/csv", "text/csv\u200b", "\u200btext/csv; charset=utf-8",
	} {
		ex := export("https://app.example.test/download", "=2+5")
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct},
		}
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
			t.Fatalf("ct %q entries = %+v", ct, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/x.tsv", "=2+5\n"),
		export("https://app.example.test/x.tsv/", "name\tnote\nalice\t=2+5\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
		entries[0].Hits != 2 {
		t.Fatalf("tsv path entries = %+v", entries)
	}
}

func TestWave41CUHeaderPunctuationShape(t *testing.T) {
	for name, body := range map[string]string{
		"price header":   "price (usd),note\n5,=2+5\n6,hello\n",
		"paren header":   "email (work),note\na@b.c,=2+5\nx@y.z,hello\n",
		"slash header":   "path/name,note\na/b,=2+5\nc/d,hello\n",
		"formula header": "=2+5,note\nalice,hello\nbob,world\n",
	} {
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/download", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			entries[0].Hits != 1 {
			t.Fatalf("%s entries = %+v", name, entries)
		}
	}
}

func TestWave41CUFormulaPrefixesAndAtRef(t *testing.T) {
	cases := map[string]string{
		"\n=2+5":     "equals",
		"\r\n=2+5":   "carriage-return",
		"\v=2+5":     "equals",
		"\f=2+5":     "equals",
		" \n\t=2+5":  "tab",
		"@A1":        "at",
		"@A1:B2":     "at",
		"@Sheet1!A1": "at",
		"@$A$1":      "at",
		"\n@SUM(A1)": "at",
		"\r\n+2+5":   "carriage-return",
	}
	for cell, want := range cases {
		class, ok := formulaClass(cell)
		if !ok || class != want {
			t.Errorf("formulaClass(%q) = (%q, %v), want (%q, true)",
				cell, class, ok, want)
		}
	}
	for _, cell := range []string{"@alice", "@SUM", "\nhello", "\n-5"} {
		if class, ok := formulaClass(cell); ok {
			t.Errorf("formulaClass(%q) = (%q, true), want quiet", cell, class)
		}
	}
}

func TestWave41CUEuropeanAndAccountingNumbers(t *testing.T) {
	for _, cell := range []string{
		"-1.000,50", "+1.234,56", "-1.234.567,89", "+1.000,00",
		"-(5)", "+(1,000)", "-(1,000.50)", "=(5)", "=-(5)",
		"=+(1,000.50)",
	} {
		if class, ok := formulaClass(cell); ok {
			t.Errorf("formulaClass(%q) = (%q, true), want number", cell, class)
		}
	}
	// Arithmetic behind those shapes still flags.
	for _, cell := range []string{
		"-1.000,50+5", "-(5)+3", "=(5)+3", "=-(A1)", "-(A1+B1)",
	} {
		if _, ok := formulaClass(cell); !ok {
			t.Errorf("formulaClass(%q) not flagged, want formula", cell)
		}
	}
}
