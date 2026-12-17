package csvguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 39: sign-chain and cell-reference formulas
// flag, TSV/semicolon exports are recognised by shape and
// content type, .csv path spellings count, and identity/
// method padding cannot split aggregation or inject.

func TestWave39SignChainAndCellRefFormulas(t *testing.T) {
	for _, cell := range []string{
		"=+2+5", "=-2+5", "=@SUM(A1)", "= +2+5", "= -A1",
		"+A1", "-A1", "+AA100", "-B2", "\t=+2+5",
	} {
		if _, ok := formulaClass(cell); !ok {
			t.Fatalf("formulaClass(%q) not flagged, want formula", cell)
		}
	}
	for _, cell := range []string{
		"=+5", "=-5", "=+alice", "+alice", "-alice",
		"+A", "-A1B", "=2", "+2024", "-2024",
	} {
		if class, ok := formulaClass(cell); ok {
			t.Fatalf("formulaClass(%q) = (%q, true), want quiet", cell, class)
		}
	}
}

func TestWave39DelimitedShapeDetection(t *testing.T) {
	for name, tc := range map[string]struct{ url, ct, body string }{
		"semicolon shape": {"https://app.example.test/download", "",
			"name;note\nalice;=2+5\nbob;hello\n"},
		"tab shape": {"https://app.example.test/download", "",
			"name\tnote\nalice\t=2+5\nbob\thello\n"},
		"tsv content type": {"https://app.example.test/download",
			"text/tab-separated-values", "name\tnote\nalice\t=2+5\n"},
		"x-csv content type": {"https://app.example.test/download",
			"application/x-csv", "name,note\nalice,=2+5\n"},
		"text x-csv": {"https://app.example.test/download",
			"text/x-csv; charset=utf-8", "name,note\nalice,=2+5\n"},
	} {
		ex := export(tc.url, tc.body)
		if tc.ct != "" {
			ex.ResponseHeaders = []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: tc.ct},
			}
		}
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			entries[0].Hits != 1 {
			t.Fatalf("%s entries = %+v", name, entries)
		}
	}
	// Clean TSV is inventoried quiet, not ignored.
	entries := Analyze([]models.Exchange{export(
		"https://app.example.test/download", "name\tnote\nalice\thello\nbob\tworld\n")})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("clean tsv entries = %+v", entries)
	}
	// A single semicolon line is not an export by shape.
	entries = Analyze([]models.Exchange{export(
		"https://app.example.test/page", "name;note")})
	if len(entries) != 0 {
		t.Fatalf("single-line entries = %+v", entries)
	}
}

func TestWave39CSVPathSpellings(t *testing.T) {
	for _, raw := range []string{
		"https://app.example.test/export.csv",
		"https://app.example.test/export.CSV",
		"https://app.example.test/export.csv/",
		"https://app.example.test/export.csv;jsessionid=SECRET",
		"https://app.example.test/export%2Ecsv",
	} {
		entries := Analyze([]models.Exchange{export(raw, "=2+5")})
		if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
			strings.Contains(entries[0].Detail(), "SECRET") {
			t.Fatalf("url %s entries = %+v", raw, entries)
		}
	}
	// Lookalike paths do not invent an export from one cell.
	for _, raw := range []string{
		"https://app.example.test/export.csvx",
		"https://app.example.test/exportcsv",
		"https://app.example.test/csv/export",
	} {
		if entries := Analyze([]models.Exchange{export(raw, "=2+5")}); len(entries) != 0 {
			t.Fatalf("url %s entries = %+v, want none", raw, entries)
		}
	}
}

func TestWave39IdentityMethodPadding(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL:          "https://app.example.test/a.csv",
			ResponseBody: "name,note\nalice,=2+5\n"}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE", "G\x00ET"), mk("alice", "GET"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("entries = %+v", entries)
	}
	again := Analyze([]models.Exchange{
		mk("alice", "GET"), mk(" alice ", " get "), mk("alice\nFAKE", "G\x00ET"),
	})
	if !reflect.DeepEqual(entries, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
}

func TestWave39EmptyMalformedHuge(t *testing.T) {
	for _, body := range []string{"", ",", "\x00\xff,\x00", strings.Repeat("a,", 100000)} {
		_ = Analyze([]models.Exchange{export("https://app.example.test/a.csv", body)})
	}
	body := "name,note\n" + strings.Repeat("alice,hello\n", 20000) +
		"mallory,=HYPERLINK(SECRET)\n"
	entries := Analyze([]models.Exchange{export("https://app.example.test/a.csv", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
		strings.Contains(entries[0].Detail(), "SECRET") ||
		strings.Contains(entries[0].Detail(), "mallory") {
		t.Fatalf("huge entries = %+v", entries)
	}
}
