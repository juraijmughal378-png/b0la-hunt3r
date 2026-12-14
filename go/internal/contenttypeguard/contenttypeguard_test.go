package contenttypeguard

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

func page(url, body, contentType string) models.Exchange {
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
	if contentType != "" {
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: contentType}}
	} else {
		ex.ResponseHeaders = []models.HeaderRecord{}
	}
	return ex
}

func TestHTMLBodyNonHTMLTypeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/upload/1",
			`<html><script>alert(1)</script></html>`, "text/plain; charset=utf-8"),
		page("https://app.example.test/upload/2",
			`<!doctype html><html></html>`, "image/png"),
		page("https://app.example.test/upload/3",
			`<svg onload=alert(1)>`, "text/plain; charset=utf-8"),
	})
	by := verdicts(entries)
	e, ok := by[VerdictHTMLBodyNonHTMLType]
	if !ok || !e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, en := range entries {
		if strings.Contains(en.Detail(), "alert") {
			t.Fatalf("detail leaks body: %s", en.Detail())
		}
	}
}

func TestJSONBodyHTMLTypeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/data", `{"ok":true}`,
			"text/html; charset=utf-8"),
		page("https://api.example.test/data", `plain words here`,
			"text/html; charset=utf-8"),
	})
	e, ok := verdicts(entries)[VerdictNonHTMLBodyHTMLType]
	if !ok || !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMissingTypeAndCharsetQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `{"ok":true}`, ""),
		page("https://app.example.test/a", `<html></html>`, "text/html"),
		page("https://app.example.test/a", `hello`, "text/plain"),
	})
	by := verdicts(entries)
	if e := by[VerdictMissingContentType]; e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictMissingCharset]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// Missing charset suppresses the good shape.
	if _, ok := by[VerdictTypeMatchesBody]; ok {
		t.Fatalf("good shape not suppressed: %+v", entries)
	}
}

func TestMatchesAndMismatchQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/a", `{"ok":true}`, "application/json"),
		page("https://api.example.test/a", `<html></html>`,
			"text/html; charset=utf-8"),
		page("https://api.example.test/a", `{"ok":true}`,
			"text/plain; charset=utf-8"),
		page("https://api.example.test/a", "\x89PNG\r\n\x1a\n....", "image/png"),
	})
	by := verdicts(entries)
	if e := by[VerdictTypeMatchesBody]; e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictDeclaredMismatch]; e.Loud || e.Hits != 1 ||
		e.Shapes[0] != "text->json" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNilHeadersUnjudgeable(t *testing.T) {
	ex := page("https://app.example.test/a", `<html></html>`, "text/plain")
	ex.ResponseHeaders = nil
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	// Present but valueless: also unjudgeable.
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true}}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/data", `{"ok":true}`, "application/json"),
		func() models.Exchange {
			ex := page("https://api.example.test/data", `{"ok":true}`,
				"application/json")
			ex.IdentityLabel = "bob"
			return ex
		}(),
	})
	if e := verdicts(entries)[VerdictTypeMatchesBody]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTMLBodyNonHTMLType, VerdictNonHTMLBodyHTMLType,
		VerdictMissingContentType, VerdictMissingCharset,
		VerdictDeclaredMismatch, VerdictTypeMatchesBody,
	} {
		e := Entry{Template: "/data", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"json->json"}}
		if d := e.Detail(); !strings.Contains(d, "/data") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://api.example.test/users/42/data"); got != "/users/{id}/data" {
		t.Fatalf("templateOf = %q", got)
	}
}
