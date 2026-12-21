package csvguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 12 AD: sheet/external/string-literal and sign-chain
// formulas flag, UTF-16 (Excel) exports are read, pipe
// exports and Unicode headers are recognised by shape,
// duplicate Content-Type records are judged each, and
// identity/method/template padding cannot split
// aggregation or inject detail lines.

func TestWave12ADSheetAndChainFormulas(t *testing.T) {
	for _, cell := range []string{
		"+Sheet1!A1", "-Sheet1!$A$1", "=+Sheet1!A1",
		"='My Sheet'!A1", `="a"&A1`, "=[Book1]Sheet1!A1",
		"+'My Sheet'!A1", "=--A1", "=++SUM(A1)", "=+-2+5",
		"=$A$1", "+$A1", "-A$1", "+A1:B2", "-Sheet1!A1:B2",
	} {
		if _, ok := formulaClass(cell); !ok {
			t.Errorf("formulaClass(%q) not flagged, want formula", cell)
		}
	}
	for _, cell := range []string{
		"+Great!", "+hello!world", `="a+b"`, "='a+b'",
		"=--alice", "=++5", "+$5", "-$5.00", "+A1B",
	} {
		if class, ok := formulaClass(cell); ok {
			t.Errorf("formulaClass(%q) = (%q, true), want quiet", cell, class)
		}
	}
}

func utf16(s string, littleEndian bool) string {
	var b strings.Builder
	if littleEndian {
		b.WriteString("\xff\xfe")
	} else {
		b.WriteString("\xfe\xff")
	}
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

func TestWave12ADUTF16Export(t *testing.T) {
	for _, le := range []bool{true, false} {
		body := utf16("name,note\nalice,=2+5\n", le)
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/x.csv", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			entries[0].Hits != 1 {
			t.Fatalf("utf16 le=%v entries = %+v", le, entries)
		}
		// Shape alone (no .csv path) also recognises it.
		entries = Analyze([]models.Exchange{
			export("https://app.example.test/download", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
			t.Fatalf("utf16 shape le=%v entries = %+v", le, entries)
		}
		// Clean UTF-16 export is inventoried quiet.
		entries = Analyze([]models.Exchange{
			export("https://app.example.test/x.csv",
				utf16("name,note\nalice,hello\n", le)),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
			t.Fatalf("utf16 clean le=%v entries = %+v", le, entries)
		}
	}
}

func TestWave12ADPipeAndUnicodeHeaderShape(t *testing.T) {
	for name, body := range map[string]string{
		"pipe":           "name|note\nalice|=2+5\nbob|hello\n",
		"unicode header": "café,note\nalice,=2+5\nbob,hello\n",
		// Semicolon export whose quoted header carries a
		// comma: the majority delimiter in the header wins.
		"semicolon quoted comma": "\"last, first\";note;extra\nalice;=2+5;x\nbob;hello;y\n",
	} {
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/download", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			entries[0].Hits != 1 {
			t.Fatalf("%s entries = %+v", name, entries)
		}
	}
	// Clean pipe export is inventoried, not ignored.
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/download", "name|note\nalice|hello\nbob|world\n"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("clean pipe entries = %+v", entries)
	}
}

func TestWave12ADDupContentTypeAndPath(t *testing.T) {
	ex := export("https://app.example.test/download", "=2+5")
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
		{Name: "content-type", Present: true, Value: "text/csv; charset=utf-8"},
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
		t.Fatalf("dup ct entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		export("https://app.example.test/export.csv//", "=2+5"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells {
		t.Fatalf("double-slash csv entries = %+v", entries)
	}
}

func TestWave12ADIdentityMethodTemplatePadding(t *testing.T) {
	mk := func(id, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: url, ResponseBody: "name,note\nalice,=2+5\n"}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/a.csv"),
		mk("alice\u2028FAKE", "G\u200bET", "https://app.example.test/a.csv"),
		mk("alice\u200b", "G\u00a0ET", "https://app.example.test/%0aFAKE/a.csv"),
		mk("", "GET", "https://app.example.test/a.csv"),
	})
	// The %0a segment is a different template; find the
	// main group and check no entry injects or splits.
	total := 0
	for _, e := range entries {
		total += e.Hits
		if e.Method != "GET" {
			t.Fatalf("method not normalised: %+v", entries)
		}
		for _, id := range e.Identities {
			if id != "alice" {
				t.Fatalf("identity %q in %+v, want only alice", id, entries)
			}
		}
		if strings.ContainsAny(e.Template+e.Detail(), "\n\r\u2028\u2029") {
			t.Fatalf("injection: template %q detail %q", e.Template, e.Detail())
		}
	}
	if total != 4 {
		t.Fatalf("total hits = %d, entries = %+v", total, entries)
	}
}
