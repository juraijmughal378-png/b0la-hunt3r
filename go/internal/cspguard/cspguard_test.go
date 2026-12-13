package cspguard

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

func htmlPage(headers []models.HeaderRecord, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/dashboard", ResponseBody: body,
		ResponseHeaders: headers}
}

func cspHeader(shape models.CSPShape) []models.HeaderRecord {
	return []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
		{Name: "content-security-policy", Present: true, CSP: &shape},
	}
}

func TestMissingOnHTMLLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
		}, "<html><body>hi</body></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMissingOnJSONNotJudged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "application/json"},
		}, `{"ok":true}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestReportOnlyOnlyLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
			{Name: "content-security-policy-report-only", Present: true},
		}, "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictReportOnlyOnly || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUnsafeShapesLoud(t *testing.T) {
	shape := models.ParseCSPShape(
		"default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval' * data:; object-src 'self'")
	entries := Analyze([]models.Exchange{htmlPage(cspHeader(shape), "<html></html>")})
	by := verdicts(entries)
	for _, v := range []string{VerdictScriptUnsafeInline, VerdictScriptUnsafeEval,
		VerdictScriptWildcard, VerdictScriptDataBlob} {
		if e, ok := by[v]; !ok || !e.Loud {
			t.Fatalf("missing loud %s in %+v", v, entries)
		}
	}
	for _, v := range []string{VerdictObjectSrcUnset, VerdictBaseURIUnset,
		VerdictFrameAncestorsUnset} {
		if e, ok := by[v]; !ok || e.Loud {
			t.Fatalf("missing quiet %s in %+v", v, entries)
		}
	}
}

func TestNonceSupersedesUnsafeInline(t *testing.T) {
	// The strict-policy fallback: nonce + unsafe-inline is
	// ignored by nonce-aware browsers, not a hole.
	shape := models.ParseCSPShape(
		"script-src 'nonce-abc123' 'strict-dynamic' https: 'unsafe-inline'; " +
			"object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
	entries := Analyze([]models.Exchange{htmlPage(cspHeader(shape), "<html></html>")})
	by := verdicts(entries)
	if _, ok := by[VerdictScriptUnsafeInline]; ok {
		t.Fatalf("nonce fallback judged loud: %+v", entries)
	}
	if e, ok := by[VerdictStrongShape]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMetaOnlyPolicy(t *testing.T) {
	body := `<html><head><meta http-equiv="Content-Security-Policy" ` +
		`content="default-src 'self'; script-src 'unsafe-inline'"></head></html>`
	entries := Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
		}, body),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictMetaOnly]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictScriptUnsafeInline]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUnjudgeableWhenHeadersNotCaptured(t *testing.T) {
	entries := Analyze([]models.Exchange{
		htmlPage(nil, "<html><body>hi</body></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPresenceWithoutShapeIsQuietInventory(t *testing.T) {
	// Pre-shape recording: CSP header present, no shape.
	entries := Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
			{Name: "content-security-policy", Present: true},
		}, "<html></html>"),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("loud verdict from presence-only CSP: %+v", entries)
		}
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictMissingOnHTML, VerdictReportOnlyOnly, VerdictScriptUnsafeInline,
		VerdictScriptUnsafeEval, VerdictScriptWildcard, VerdictScriptDataBlob,
		VerdictObjectSrcUnset, VerdictBaseURIUnset, VerdictFrameAncestorsUnset,
		VerdictMetaOnly, VerdictStrongShape, VerdictUnjudgeable,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
}

// Coverage review 2026-12-13: a shape-less CSP header
// beside a shaped one must not change the verdict with
// header order.
func TestShapelessHeaderOrderIndependent(t *testing.T) {
	shape := models.ParseCSPShape("script-src 'unsafe-inline'")
	shaped := models.HeaderRecord{Name: "content-security-policy", Present: true, CSP: &shape}
	shapeless := models.HeaderRecord{Name: "content-security-policy", Present: true}
	ct := models.HeaderRecord{Name: "content-type", Present: true, Value: "text/html"}
	for _, headers := range [][]models.HeaderRecord{
		{ct, shaped, shapeless},
		{ct, shapeless, shaped},
	} {
		entries := Analyze([]models.Exchange{htmlPage(headers, "<html></html>")})
		if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
			t.Fatalf("headers %+v: entries = %+v", headers, entries)
		}
	}
}
