package csvguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// covExchange builds an exchange with explicit identity,
// method and status for aggregation and boundary tests.
func covExchange(identity, method string, status int, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: url, ResponseBody: body}
}

const covFormulaBody = "name,note\nalice,=2+5\n"
const covCleanBody = "name,note\nalice,hello\n"

func TestAnalyzeEmptyAndUnusableURLs(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("Analyze(nil) = %+v, want no entries", got)
	}
	// Relative, hostless and unparseable URLs are skipped
	// even when the body is a formula-bearing CSV: there is
	// no endpoint to attribute the signal to.
	for _, raw := range []string{
		"/reports/export.csv",
		"reports/export.csv",
		"https:///reports/export.csv",
		"://missing-scheme/export.csv",
		"https://exa mple.test/export.csv",
		"",
	} {
		entries := Analyze([]models.Exchange{
			export(raw, covFormulaBody),
		})
		if len(entries) != 0 {
			t.Fatalf("Analyze(URL %q) = %+v, want no entries", raw, entries)
		}
	}
}

func TestAnalyzeStatusBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{100, 199, 300, 301, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/skipped.csv", covFormulaBody))
	}
	for _, status := range []int{299, 200, 204, 201} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/kept.csv", covCleanBody))
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Template != "/kept.csv" {
		t.Fatalf("entries = %+v, want only the 2xx export", entries)
	}
	if entries[0].Hits != 4 {
		t.Fatalf("hits = %d, want 4 (one per 2xx response)", entries[0].Hits)
	}
	if want := []int{200, 201, 204, 299}; !reflect.DeepEqual(entries[0].Statuses, want) {
		t.Fatalf("statuses = %v, want sorted %v", entries[0].Statuses, want)
	}
}

func TestAnalyzeTruncatesOversizedBody(t *testing.T) {
	padding := strings.Repeat("pad,row\n", 40000) // 320000 bytes

	// A formula cell beyond the scan bound is not seen: the
	// export inventories as quiet rather than scanning an
	// unbounded body.
	beyond := "name,note\n" + padding + "alice,=2+5\n"
	if len(beyond) <= maxBodyScan {
		t.Fatalf("test body %d bytes does not exceed bound %d", len(beyond), maxBodyScan)
	}
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/big.csv", beyond),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExportNoFormula {
		t.Fatalf("formula beyond bound: entries = %+v", entries)
	}

	// A formula cell inside the bound is still counted, and
	// the padding after it adds no extra hits.
	within := covFormulaBody + padding
	entries = Analyze([]models.Exchange{
		export("https://app.example.test/big.csv", within),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells ||
		entries[0].Hits != 1 {
		t.Fatalf("formula within bound: entries = %+v", entries)
	}
}

func TestAnalyzeSortOrderAndAggregation(t *testing.T) {
	loud := func(method, path string) models.Exchange {
		return covExchange("alice", method, 200,
			"https://app.example.test"+path, covFormulaBody)
	}
	quiet := func(method, path string) models.Exchange {
		return covExchange("alice", method, 200,
			"https://app.example.test"+path, covCleanBody)
	}
	entries := Analyze([]models.Exchange{
		quiet("POST", "/a.csv"),
		loud("GET", "/c.csv"),
		quiet("GET", "/d.csv"),
		loud("POST", "/a.csv"),
		loud("GET", "/a.csv"),
		quiet("GET", "/a.csv"),
		loud("DELETE", "/a.csv"),
		loud("GET", "/b.csv"),
	})
	type key struct {
		loud     bool
		method   string
		template string
	}
	want := []key{
		{true, "DELETE", "/a.csv"},
		{true, "GET", "/a.csv"},
		{true, "GET", "/b.csv"},
		{true, "GET", "/c.csv"},
		{true, "POST", "/a.csv"},
		{false, "GET", "/a.csv"},
		{false, "GET", "/d.csv"},
		{false, "POST", "/a.csv"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v, want %d", entries, len(want))
	}
	for i, w := range want {
		got := key{entries[i].Loud, entries[i].Method, entries[i].Template}
		if got != w {
			t.Fatalf("entries[%d] = %+v, want %+v (all: %+v)", i, got, w, entries)
		}
	}
	// The same endpoint can carry both verdicts; the loud
	// one sorts first and hits stay separate.
	if entries[1].Verdict != VerdictFormulaCells ||
		entries[5].Verdict != VerdictExportNoFormula {
		t.Fatalf("both-verdict ordering wrong: %+v", entries)
	}
}

func TestAnalyzeMethodNormalisationAndDedup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("bob", " get ", 201, "https://app.example.test/a.csv", covFormulaBody),
		covExchange("alice", "GET", 200, "https://app.example.test/a.csv", covFormulaBody),
		covExchange("bob", "get", 201, "https://app.example.test/a.csv", covFormulaBody),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one aggregated entry", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 3 {
		t.Fatalf("entry = %+v, want method GET and 3 hits", e)
	}
	if want := []string{"alice", "bob"}; !reflect.DeepEqual(e.Identities, want) {
		t.Fatalf("identities = %v, want %v", e.Identities, want)
	}
	if want := []int{200, 201}; !reflect.DeepEqual(e.Statuses, want) {
		t.Fatalf("statuses = %v, want %v", e.Statuses, want)
	}
	if want := []string{"equals"}; !reflect.DeepEqual(e.Leading, want) {
		t.Fatalf("leading = %v, want %v", e.Leading, want)
	}
}

func TestBodyShapeRejections(t *testing.T) {
	// None of these is served from a .csv path or with a CSV
	// content type, so only body shape could claim them.
	cases := map[string]string{
		"empty":              "",
		"whitespace only":    "  \n\t\n",
		"json object":        `{"name":"alice","note":"=2+5"}`,
		"json array":         `[{"name":"alice"}]`,
		"html":               "<html><body>a,b</body></html>",
		"single comma line":  "name,note\n",
		"header no comma":    "name note\nalice,hello\n",
		"semicolon header":   "name;note,extra\nalice,hello,x\n",
		"symbol in header":   "name,note$field\nalice,hello\n",
		"numeric header":     "123,456\n7,8\n",
		"comma minority":     "name,note\nalice\nbob\ncarol\n",
		"comma exactly half": "name,note\nalice,hello\nbob\ncarol\n",
		"plain prose":        "hello world\nthis is not a table\n",
	}
	for name, body := range cases {
		entries := Analyze([]models.Exchange{
			export("https://app.example.test/reports/download", body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s: entries = %+v, want none", name, entries)
		}
	}
}

func TestCSVRecognitionVariants(t *testing.T) {
	// Body shape with every allowed header character class:
	// quoted name, digits, underscore, hyphen, dot, spaces.
	byShape := export("https://app.example.test/reports/download",
		"\"full name\",user_id-2,score.5\nalice,7,9\nbob,8,10\n")
	// CRLF line endings still read as a CSV shape.
	crlf := export("https://app.example.test/reports/download",
		"name,note\r\nalice,hello\r\nbob,world\r\n")
	// Uppercase content type still counts.
	byType := export("https://app.example.test/reports/download", covFormulaBody)
	byType.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "TEXT/CSV; Charset=UTF-8"},
	}
	// Uppercase .CSV path still counts, whatever the body.
	byPath := export("https://app.example.test/reports/EXPORT.CSV", `{"not":"csv"}`)
	// A CSV content type with an empty body is an inventoried
	// quiet export, not a crash or a skipped response.
	emptyByType := export("https://app.example.test/reports/empty", "")
	emptyByType.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/csv"},
	}
	// A header recorded as not present must not claim CSV.
	absentHeader := export("https://app.example.test/page", "<html>hi</html>")
	absentHeader.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: false, Value: "text/csv"},
	}

	entries := Analyze([]models.Exchange{
		byShape, crlf, byType, byPath, emptyByType, absentHeader,
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v, want 4", entries)
	}
	byTemplate := map[string]Entry{}
	loudDownloads := 0
	for _, e := range entries {
		if e.Template == "/reports/download" && e.Verdict == VerdictFormulaCells {
			loudDownloads = e.Hits
		}
		if _, seen := byTemplate[e.Template]; !seen {
			byTemplate[e.Template] = e
		}
	}
	if loudDownloads != 1 {
		t.Fatalf("loud download hits = %d, want 1 (entries %+v)", loudDownloads, entries)
	}
	// byShape and crlf share the quiet /reports/download
	// group: two clean exports aggregated.
	quietDownloads := 0
	for _, e := range entries {
		if e.Template == "/reports/download" && e.Verdict == VerdictExportNoFormula {
			quietDownloads = e.Hits
		}
	}
	if quietDownloads != 2 {
		t.Fatalf("quiet download hits = %d, want 2 (entries %+v)", quietDownloads, entries)
	}
	if e := byTemplate["/reports/EXPORT.CSV"]; e.Verdict != VerdictExportNoFormula {
		t.Fatalf("uppercase .CSV entry = %+v", e)
	}
	if e := byTemplate["/reports/empty"]; e.Verdict != VerdictExportNoFormula || e.Hits != 1 {
		t.Fatalf("empty CSV entry = %+v", e)
	}
}

func TestCSVRowsParsing(t *testing.T) {
	cases := []struct {
		name string
		body string
		want [][]string
	}{
		{"empty body", "", [][]string{}},
		{"blank lines only", "\n\r\n\n", [][]string{}},
		{"ragged rows", "a,b,c\nd\ne,f\n",
			[][]string{{"a", "b", "c"}, {"d"}, {"e", "f"}}},
		{"quoted comma", "name,note\nalice,\"hello, world\"\n",
			[][]string{{"name", "note"}, {"alice", "hello, world"}}},
		{"quoted newline", "\"a\nb\",c\nd,e\n",
			[][]string{{"a\nb", "c"}, {"d", "e"}}},
		{"lazy bare quote", "name,note\nsay \"hi,there\n",
			[][]string{{"name", "note"}, {`say "hi`, "there"}}},
		{"crlf", "a,b\r\nc,d\r\n",
			[][]string{{"a", "b"}, {"c", "d"}}},
		{"leading space kept", "name,note\nalice, =2+5\n",
			[][]string{{"name", "note"}, {"alice", " =2+5"}}},
	}
	for _, tc := range cases {
		if got := csvRows(tc.body); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s: csvRows(%q) = %q, want %q", tc.name, tc.body, got, tc.want)
		}
	}
}

func TestFormulaClassVariants(t *testing.T) {
	cases := []struct {
		cell  string
		class string
		ok    bool
	}{
		// Leading-character classes, including the
		// sanitiser-bypass prefixes.
		{"=2+5", "equals", true},
		{"=A1", "equals", true},
		{"=(1+2)", "equals", true},
		{"  =2+5", "equals", true},
		{`"=2+5`, "equals", true},
		{"+2+5", "plus", true},
		{"+(1+2)", "plus", true},
		{"-2+5", "minus", true},
		{"-SUM(A1)", "minus", true},
		{"@SUM(A1)", "at", true},
		{"@A+B", "at", true},
		{" @SUM(A1)", "at", true},
		{"\t=2+5", "tab", true},
		{"\t =2+5", "tab", true},
		{"\"\t=2+5", "tab", true},
		{"\r=2+5", "carriage-return", true},
		{"\r\t+2+5", "carriage-return", true},
		// Prefixes with nothing formula-shaped behind them.
		{"\thello", "", false},
		{"\t-5", "", false},
		{"\t", "", false},
		{"\r ", "", false},
		{"   ", "", false},
		{`"`, "", false},
		// Bare operators and plain signed numbers.
		{"=", "", false},
		{"+", "", false},
		{"-", "", false},
		{"@", "", false},
		{"-5", "", false},
		{"+5.5", "", false},
		{"-5 ", "", false},
		// Operator with no formula body behind it.
		{"=2", "", false},
		{"= 2+5", "equals", true}, // fixed 2026-12-13: spreadsheets accept the space
		{"==2+5", "", false},
		{"+A", "", false},
		{"@SUM", "", false},
		{"@alice", "", false},
		{"@1+2", "", false},
	}
	for _, tc := range cases {
		class, ok := formulaClass(tc.cell)
		if class != tc.class || ok != tc.ok {
			t.Fatalf("formulaClass(%q) = (%q, %v), want (%q, %v)",
				tc.cell, class, ok, tc.class, tc.ok)
		}
	}
}

func TestTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                          "/",
		"https://app.example.test":  "/",
		"https://app.example.test/": "/",
		"://unparseable":            "/",
		"https://app.example.test/;jsessionid=abc":     "/",
		"https://app.example.test/reports;v=2/a.csv":   "/reports/a.csv",
		"https://app.example.test/;jsessionid=x/a.csv": "/a.csv",
		"https://app.example.test/users/42/a.csv":      "/users/{id}/a.csv",
		// UUID segment.
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/a.csv": "/users/{id}/a.csv",
		// 24-hex ObjectId segment, lower and upper case.
		"https://app.example.test/users/507f1f77bcf86cd799439011/a.csv": "/users/{id}/a.csv",
		"https://app.example.test/users/507F1F77BCF86CD799439011/a.csv": "/users/{id}/a.csv",
		// Ordinary slugs survive verbatim.
		"https://app.example.test/reports/monthly-export/a.csv": "/reports/monthly-export/a.csv",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestIsIDShapedEdges(t *testing.T) {
	cases := map[string]bool{
		"42":  true,
		"007": true,
		"":    false,
		"12a": false,
		"a12": false,
		// UUID shape is dashes at fixed positions.
		"550e8400-e29b-41d4-a716-446655440000": true,
		"550e8400e29b-41d4-a716-4466554400000": false, // 36 chars, dash misplaced
		"550e8400-e29b-41d4-a716-44665544000":  false, // 35 chars
		// 24-hex ObjectId shape.
		"507f1f77bcf86cd799439011":  true,
		"507F1F77BCF86CD799439011":  true,
		"507f1f77bcf86cd79943901g":  false, // 24 chars, non-hex tail
		"zzzzzzzzzzzzzzzzzzzzzzzz":  false, // 24 chars, no hex at all
		"507f1f77bcf86cd79943901":   false, // 23 hex chars
		"507f1f77bcf86cd7994390111": false, // 25 hex chars
		"monthly-export":            false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("0") || isAllDigits("0a") {
		t.Fatal("isAllDigits edge behaviour wrong")
	}
}

func TestDetailVariants(t *testing.T) {
	loud := Entry{
		Template: "/reports/export.csv", Method: "GET",
		Verdict: VerdictFormulaCells, Loud: true,
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Leading: []string{"equals", "tab"},
	}
	d := loud.Detail()
	for _, want := range []string{
		"GET /reports/export.csv",
		"3 formula-leading cell(s)",
		"leading classes: equals, tab",
		"identities alice, bob",
		"statuses [200 201]",
		"signal only",
		"apostrophe",
	} {
		if !strings.Contains(d, want) {
			t.Fatalf("loud Detail() = %q, missing %q", d, want)
		}
	}

	quiet := Entry{
		Template: "/reports/export.csv", Method: "POST",
		Verdict:    VerdictExportNoFormula,
		Identities: []string{"alice"}, Hits: 2, Statuses: []int{200},
	}
	d = quiet.Detail()
	for _, want := range []string{
		"POST /reports/export.csv",
		"no formula-leading cells",
		"2 hit(s)",
		"identities alice",
	} {
		if !strings.Contains(d, want) {
			t.Fatalf("quiet Detail() = %q, missing %q", d, want)
		}
	}

	// A zero Entry renders without panicking.
	if d := (Entry{}).Detail(); !strings.Contains(d, "no formula-leading cells") {
		t.Fatalf("zero Entry Detail() = %q", d)
	}
}
