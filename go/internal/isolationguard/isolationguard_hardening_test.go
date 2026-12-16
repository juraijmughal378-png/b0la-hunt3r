package isolationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.

// COEP: unsafe-none is the explicit "no embedder policy"
// value and an unrecognised value is ignored by browsers —
// neither is an isolation attempt that failed. require-corp
// and credentialless without an isolating COOP still flag,
// and a present-but-valueless COEP is still judged on
// presence (never guessed, never dropped).
func TestHardeningCOEPValues(t *testing.T) {
	for _, coep := range []string{"unsafe-none", "banana"} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-embedder-policy", coep)),
		})
		if _, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; ok {
			t.Errorf("COEP %q entries = %+v, want no COEP verdict", coep, entries)
		}
	}
	for _, coep := range []string{"require-corp", "credentialless"} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-embedder-policy", coep)),
		})
		if _, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; !ok {
			t.Errorf("COEP %q entries = %+v, want COEP-without-COOP", coep, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page(hp("cross-origin-embedder-policy")),
	})
	if _, ok := verdicts(entries)[VerdictCOEPWithoutCOOP]; !ok {
		t.Fatalf("valueless COEP entries = %+v, want COEP-without-COOP", entries)
	}
}

// The missing-COOP verdict needs a real HTML document: the
// content-type essence decides (a parameter mentioning
// text/html, or text/htmlx, is not a page), and the body
// sniff anchors at the document start — "<html" buried in a
// JSON string or an <htmlx> tag is not a document, while
// BOM/doctype/comment prologs before <html> are.
func TestHardeningHTTPSHTMLJudgement(t *testing.T) {
	for _, ct := range []string{
		"application/json; note=text/html", "text/htmlx",
		"application/json",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("content-type", ct)),
		})
		if len(entries) != 0 {
			t.Errorf("content-type %q entries = %+v, want none", ct, entries)
		}
	}
	for _, ct := range []string{"text/html ; charset=utf-8", "application/xhtml+xml"} {
		entries := Analyze([]models.Exchange{
			page(hv("content-type", ct)),
		})
		if _, ok := verdicts(entries)[VerdictCOOPMissing]; !ok {
			t.Errorf("content-type %q entries = %+v, want COOP missing", ct, entries)
		}
	}
	sniff := func(body string) []Entry {
		ex := page()
		ex.ResponseHeaders = []models.HeaderRecord{}
		ex.ResponseBody = body
		return Analyze([]models.Exchange{ex})
	}
	for _, body := range []string{
		`{"note":"<html>"}`, "<htmlx>hi</htmlx>", "see <html> docs",
	} {
		if entries := sniff(body); len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		"\ufeff<!doctype html><html lang=\"en\">",
		"<!-- c --><html\nlang=\"en\">",
		"  <HTML>",
	} {
		if _, ok := verdicts(sniff(body))[VerdictCOOPMissing]; !ok {
			t.Errorf("body %q must sniff as HTML document", body)
		}
	}
}

// Permissions-Policy parsing: NBSP is not structured-field
// whitespace, a quoted "*" is an (invalid) origin not the
// wildcard, a quoted origin containing commas/parens must
// not split directives, and a second Permissions-Policy
// header is part of the policy, not invisible.
func TestHardeningPermissionsParsing(t *testing.T) {
	wild := func(headers ...models.HeaderRecord) []Entry {
		base := []models.HeaderRecord{
			hv("cross-origin-opener-policy", "same-origin")}
		return Analyze([]models.Exchange{page(append(base, headers...)...)})
	}
	for _, value := range []string{
		"camera=(self\u00a0*)",
		`camera="*"`,
		"caméra=*",
		"camera\u00a0=*",
		`fullscreen=("camera=*")`,
	} {
		entries := wild(hv("permissions-policy", value))
		if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; ok {
			t.Errorf("policy %q entries = %+v, want no wildcard", value, entries)
		}
	}
	for _, value := range []string{
		`camera=("https://a.example, (x)" *)`,
		"camera=(*)",
		"camera=(self\t*)",
	} {
		entries := wild(hv("permissions-policy", value))
		if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; !ok {
			t.Errorf("policy %q entries = %+v, want wildcard", value, entries)
		}
	}
	entries := wild(
		hv("permissions-policy", "fullscreen=(self)"),
		hv("permissions-policy", "camera=*"),
	)
	e, ok := verdicts(entries)[VerdictPermissionsWildcard]
	if !ok || len(e.Features) != 1 || e.Features[0] != "camera" {
		t.Fatalf("second policy header entries = %+v", entries)
	}
}

// NBSP padding is not HTTP optional whitespace: an
// NBSP-padded COOP value is an unrecognised value, not
// same-origin. Huge policies stay bounded and only known
// feature names are ever recorded.
func TestHardeningNBSPAndHugePolicy(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "\u00a0same-origin")),
	})
	if _, ok := verdicts(entries)[VerdictIsolated]; ok {
		t.Fatalf("NBSP-padded COOP must not read as isolating: %+v", entries)
	}
	huge := strings.Repeat("fullscreen=(self), ", 20000) + "camera=*"
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", huge)),
	})
	e, ok := verdicts(entries)[VerdictPermissionsWildcard]
	if !ok || len(e.Features) != 1 || e.Features[0] != "camera" {
		t.Fatalf("huge policy entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "fullscreen") {
		t.Fatalf("detail echoes non-sensitive directives: %s", e.Detail())
	}
}
