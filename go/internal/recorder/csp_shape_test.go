package recorder

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// CSP shape capture (2026-12-13): the policy value —
// nonce included — is reduced to categories at capture
// and never stored, exported or re-imported.
func TestCSPCaptureStoresShapeNotValue(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy",
		"script-src 'nonce-SECRETNONCEVALUE' 'strict-dynamic'; object-src 'none'")
	records := captureHTTPHeaders(h)
	if len(records) != 1 {
		t.Fatalf("records = %+v", records)
	}
	rec := records[0]
	if rec.Value != "" {
		t.Fatalf("CSP value stored: %q", rec.Value)
	}
	if rec.CSP == nil || !rec.CSP.ScriptNonceOrHash || !rec.CSP.ScriptStrictDynamic ||
		!rec.CSP.ObjectSrcNone {
		t.Fatalf("shape = %+v", rec.CSP)
	}
}

func TestCSPExportRoundTripNoNonce(t *testing.T) {
	shape := models.ParseCSPShape("script-src 'unsafe-inline' 'unsafe-eval'")
	exchanges := []models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/", ResponseBody: "<html></html>",
		ResponseHeaders: []models.HeaderRecord{
			{Name: "content-security-policy", Present: true,
				Value: "script-src 'nonce-SECRETNONCEVALUE'", CSP: &shape},
			// Shape planted on a non-CSP header must drop.
			{Name: "x-custom", Present: true, CSP: &shape},
		},
	}}
	path := filepath.Join(t.TempDir(), "export.json")
	if err := DumpExchanges(exchanges, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SECRETNONCEVALUE") ||
		strings.Contains(string(raw), "unsafe-inline") {
		t.Fatalf("policy text leaked into export: %s", raw)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	headers := loaded[0].ResponseHeaders
	var cspRec, customRec *models.HeaderRecord
	for i := range headers {
		switch headers[i].Name {
		case "content-security-policy":
			cspRec = &headers[i]
		case "x-custom":
			customRec = &headers[i]
		}
	}
	if cspRec == nil || cspRec.CSP == nil || !cspRec.CSP.ScriptUnsafeInline ||
		!cspRec.CSP.ScriptUnsafeEval || cspRec.Value != "" {
		t.Fatalf("csp record = %+v", cspRec)
	}
	if customRec == nil || customRec.CSP != nil {
		t.Fatalf("shape survived on non-CSP header: %+v", customRec)
	}
}

func TestCSPForeignShapeTextIgnored(t *testing.T) {
	// A foreign export smuggling text inside the shape
	// object loses it on load; booleans survive.
	dir := t.TempDir()
	path := filepath.Join(dir, "foreign.json")
	foreign := `[{"identity_label":"alice","method":"GET","status":200,` +
		`"url":"https://app.example.test/","request_body":"",` +
		`"response_body":"<html></html>","response_headers":[` +
		`{"name":"content-security-policy","present":true,` +
		`"csp":{"script_unsafe_inline":true,"nonce":"SECRETNONCEVALUE"}}]}]`
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := loaded[0].ResponseHeaders[0]
	if rec.CSP == nil || !rec.CSP.ScriptUnsafeInline {
		t.Fatalf("record = %+v", rec)
	}
	out := filepath.Join(dir, "reexport.json")
	if err := DumpExchanges(loaded, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), "SECRETNONCEVALUE") {
		t.Fatalf("planted nonce re-exported: %s", raw)
	}
}

// HAR import with header capture computes the same CSP
// shape and discards the policy text.
func TestCSPHarImportShape(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.har")
	har := `{"log":{"entries":[{"request":{"method":"GET",` +
		`"url":"https://app.example.test/","headers":[]},` +
		`"response":{"status":200,"headers":[` +
		`{"name":"Content-Security-Policy",` +
		`"value":"script-src 'nonce-SECRETNONCEVALUE' 'unsafe-eval'"}],` +
		`"content":{"text":"<html></html>"}}}]}}`
	if err := os.WriteFile(path, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadHarWithHeaders(path, "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	var rec *models.HeaderRecord
	for i := range loaded[0].ResponseHeaders {
		if loaded[0].ResponseHeaders[i].Name == "content-security-policy" {
			rec = &loaded[0].ResponseHeaders[i]
		}
	}
	if rec == nil || rec.Value != "" || rec.CSP == nil ||
		!rec.CSP.ScriptNonceOrHash || !rec.CSP.ScriptUnsafeEval {
		t.Fatalf("record = %+v", rec)
	}
}
