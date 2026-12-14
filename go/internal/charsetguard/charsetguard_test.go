package charsetguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func withCT(ex models.Exchange, ct string) models.Exchange {
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: ct}}
	return ex
}

func TestDangerousCharsetLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head><body>x</body></html>`),
			"text/html; charset=utf-7"),
		page("https://app.example.test/a",
			`<html><head><meta charset="x-user-defined"></head></html>`),
	})
	e, ok := verdicts(entries)[VerdictDangerousCharset]
	if !ok || !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Join(e.Shapes, ",") != "header:dangerous,meta:dangerous" {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestUTF8EarlyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`), "text/html; charset=utf-8"),
		page("https://app.example.test/a",
			`<!doctype html><html><head><meta charset="utf-8"></head></html>`),
		page("https://app.example.test/a",
			`<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF8"></head></html>`),
	})
	e, ok := verdicts(entries)[VerdictUTF8Early]
	if !ok || e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMissingAndNonUTF8AndConflictQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`), "text/html"),
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`), "text/html; charset=windows-1252"),
		withCT(page("https://app.example.test/a",
			`<html><head><meta charset="iso-8859-1"></head></html>`),
			"text/html; charset=utf-8"),
		// Headers not captured, no meta: missing, with the
		// limitation named in the shape.
		page("https://app.example.test/a", `<html><head></head></html>`),
	})
	by := verdicts(entries)
	if e := by[VerdictMissingCharset]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictNonUTF8Charset]; e.Loud || e.Hits != 1 ||
		e.Shapes[0] != "header:windows-1252" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCharsetConflict]; e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLateCharsetQuiet(t *testing.T) {
	late := `<html><head>` + strings.Repeat("<!-- pad -->", 100) +
		`<meta charset="utf-8"></head></html>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/late", late),
		// A header charset covers a late meta: good shape.
		withCT(page("https://app.example.test/aovered", late),
			"text/html; charset=utf-8"),
	})
	by := verdicts(entries)
	if e := by[VerdictLateCharset]; e.Loud || e.Hits != 1 ||
		e.Shapes[0] != "meta:late-utf-8" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictUTF8Early]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonHTMLSkippedAndNoLeak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withCT(page("https://api.example.test/a", `{"ok":true}`),
			"application/json"),
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`),
			"text/html; charset=planted-secret-charset"),
	})
	by := verdicts(entries)
	e, ok := by[VerdictNonUTF8Charset]
	if !ok || e.Hits != 1 || e.Shapes[0] != "header:other" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "planted-secret") {
		t.Fatalf("detail leaks charset text: %s", e.Detail())
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<html><head><meta charset="utf-8"></head></html>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/a",
			ResponseBody: `<html><head><meta charset="utf-8"></head></html>`},
	})
	if e := verdicts(entries)[VerdictUTF8Early]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictDangerousCharset, VerdictCharsetConflict,
		VerdictNonUTF8Charset, VerdictLateCharset,
		VerdictMissingCharset, VerdictUTF8Early,
	} {
		e := Entry{Template: "/a", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"meta:utf-8"}}
		if d := e.Detail(); !strings.Contains(d, "/a") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/a"); got != "/users/{id}/a" {
		t.Fatalf("templateOf = %q", got)
	}
}
