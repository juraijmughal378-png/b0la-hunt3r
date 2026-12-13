package csvguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func export(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestFormulaCellsLoudAllClasses(t *testing.T) {
	body := "name,note,amount\n" +
		"alice,=2+5,10\n" +
		"bob,+2+5,10\n" +
		"carol,-2+5,10\n" +
		"dave,@SUM(A1:A2),10\n" +
		"erin,\"\t=2+5\",10\n" +
		"frank,\"=HYPERLINK(0)\",10\n"
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/reports/export.csv", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Hits != 6 {
		t.Fatalf("hits = %d, entries = %+v", entries[0].Hits, entries)
	}
	leading := strings.Join(entries[0].Leading, ",")
	for _, class := range []string{"equals", "plus", "minus", "at", "tab"} {
		if !strings.Contains(leading, class) {
			t.Fatalf("leading = %s, missing %s", leading, class)
		}
	}
	if strings.Contains(entries[0].Detail(), "HYPERLINK") ||
		strings.Contains(entries[0].Detail(), "alice") && !strings.Contains(entries[0].Detail(), "identities alice") {
		t.Fatalf("detail leaks cell content: %s", entries[0].Detail())
	}
}

func TestNegativeNumbersNotFormula(t *testing.T) {
	body := "item,balance\nrefund,-5\nfee,-5.5\ncredit,+5\nmention,@alice\n"
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/reports/export.csv", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestContentTypeAndBodyShapeDetection(t *testing.T) {
	byHeader := export("https://app.example.test/reports/download",
		"name,note\nalice,=2+5\n")
	byHeader.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/csv; charset=utf-8"},
	}
	byShape := export("https://app.example.test/reports/download",
		"name,note\nalice,hello\nbob,world\n")
	html := export("https://app.example.test/page",
		"<html><body>name,note</body></html>")
	entries := Analyze([]models.Exchange{byHeader, byShape, html})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Verdict != VerdictFormulaCells || !entries[0].Loud {
		t.Fatalf("loud first violated: %+v", entries)
	}
	if entries[1].Verdict != VerdictExportNoFormula {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNon2xxAndAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/a.csv", "name,note\nalice,=2+5\n"),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/a.csv", ResponseBody: "name,note\nbob,+2+5\n"},
		{IdentityLabel: "bob", Method: "GET", Status: 500,
			URL: "https://app.example.test/a.csv", ResponseBody: "name,note\nbob,=2+5\n"},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{VerdictFormulaCells, VerdictExportNoFormula} {
		e := Entry{Template: "/reports/export.csv", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Leading: []string{"equals"}}
		if d := e.Detail(); !strings.Contains(d, "/reports/export.csv") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/export.csv"); got != "/users/{id}/export.csv" {
		t.Fatalf("templateOf = %q", got)
	}
}

func TestFormulaClassEdges(t *testing.T) {
	cases := map[string]bool{
		"=2+5": true, "=SUM(A1)": true, "+2+5": true, "-2+5": true,
		"@SUM(A1:A2)": true, "\t=2+5": true, "\r=2+5": true,
		"-5": false, "-5.5": false, "+5": false, "@alice": false,
		"hello": false, "": false, "=": false, "a=b": false,
	}
	for cell, want := range cases {
		if _, got := formulaClass(cell); got != want {
			t.Fatalf("formulaClass(%q) = %v, want %v", cell, got, want)
		}
	}
}
