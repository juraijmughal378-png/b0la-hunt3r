package downloadguard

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

func withHeaders(ex models.Exchange, headers ...models.HeaderRecord) models.Exchange {
	ex.ResponseHeaders = headers
	return ex
}

func hdr(name, value string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Present: true, Value: value}
}

func TestLinkVerdicts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<a href="/files/report.zip" download>same</a>`+
				`<a href="https://cdn.example.test/report.zip" download>cross</a>`+
				`<a href="http://app.example.test/report.zip" download>downgrade</a>`+
				`<a href="javascript:alert(1)" download>bad</a>`+
				`<a href="data:text/plain;base64,AAAA" download="x.txt">data</a>`+
				`<a href="/files/plain.zip">no download attr</a>`),
	})
	by := verdicts(entries)
	for verdict, loud := range map[string]bool{
		VerdictSameOriginDownload:      false,
		VerdictCrossOriginDownload:     false,
		VerdictDownloadDowngrade:       true,
		VerdictDangerousSchemeDownload: true,
	} {
		e, ok := by[verdict]
		if !ok || e.Loud != loud {
			t.Fatalf("%s: entries = %+v", verdict, entries)
		}
	}
	if e := by[VerdictDangerousSchemeDownload]; e.Hits != 2 {
		t.Fatalf("dangerous hits = %+v", e)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "cdn.example") ||
			strings.Contains(e.Detail(), "report.zip") ||
			strings.Contains(e.Detail(), "alert") {
			t.Fatalf("detail leaks: %s", e.Detail())
		}
	}
}

func TestAttachmentLikeNoDispositionLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withHeaders(page("https://app.example.test/export", "bytes"),
			hdr("content-type", "application/octet-stream")),
		withHeaders(page("https://app.example.test/export", "bytes"),
			hdr("content-type", "application/zip; boundary=x")),
	})
	by := verdicts(entries)
	e, ok := by[VerdictAttachmentNoDisposition]
	if !ok || !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Join(e.Shapes, ",") != "content-type:archive,content-type:octet-stream" {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestDispositionPresentQuiet(t *testing.T) {
	// Content-Disposition is presence-only in recordings:
	// the value is empty by design and must not be read.
	entries := Analyze([]models.Exchange{
		withHeaders(page("https://app.example.test/export", "bytes"),
			hdr("content-type", "application/zip"),
			models.HeaderRecord{Name: "content-disposition", Present: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDispositionPresent ||
		entries[0].Loud || entries[0].Shapes[0] != "disposition:present+archive" {
		t.Fatalf("entries = %+v", entries)
	}
	if !strings.Contains(entries[0].Detail(), "presence only") {
		t.Fatalf("detail must state limitation: %s", entries[0].Detail())
	}
}

func TestNilHeadersUnjudgeable(t *testing.T) {
	// No captured headers: attachment-like body shape
	// alone must not produce a disposition verdict.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/export", "bytes"),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestInlineTypesNotAttachmentLike(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withHeaders(page("https://app.example.test/doc", "%PDF-1.7"),
			hdr("content-type", "application/pdf")),
		withHeaders(page("https://app.example.test/img", "png"),
			hdr("content-type", "image/png")),
		withHeaders(page("https://app.example.test/page", "<html></html>"),
			hdr("content-type", "text/html; charset=utf-8")),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files", `<a href="/f.zip" download>x</a>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/files",
			ResponseBody: `<a href="/f.zip" download>x</a>`},
	})
	if e := verdicts(entries)[VerdictSameOriginDownload]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictDangerousSchemeDownload, VerdictDownloadDowngrade,
		VerdictAttachmentNoDisposition, VerdictCrossOriginDownload,
		VerdictDispositionPresent, VerdictSameOriginDownload,
	} {
		e := Entry{Template: "/files", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"href:same-origin"}}
		if d := e.Detail(); !strings.Contains(d, "/files") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/files"); got != "/users/{id}/files" {
		t.Fatalf("templateOf = %q", got)
	}
}
