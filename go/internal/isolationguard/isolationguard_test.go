package isolationguard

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

func hv(name, value string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Present: true, Value: value}
}

func hp(name string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Present: true}
}

// page is an https HTML response with the given response
// headers; content-type is added unless already present.
func page(resp ...models.HeaderRecord) models.Exchange {
	hasCT := false
	for _, h := range resp {
		if h.Name == "content-type" {
			hasCT = true
		}
	}
	if !hasCT {
		resp = append(resp, hv("content-type", "text/html; charset=utf-8"))
	}
	return models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/dashboard", Status: 200,
		ResponseBody:    "<html><body>hi</body></html>",
		ResponseHeaders: resp}
}

func TestCOOPUnsafeNoneLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "unsafe-none")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCOOPUnsafeNone || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCOOPMissingLoudHTTPSHTMLOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{page()})
	if len(entries) != 1 || entries[0].Verdict != VerdictCOOPMissing || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// http HTML: not judged loud.
	httpPage := page()
	httpPage.URL = "http://app.example.test/dashboard"
	if entries := Analyze([]models.Exchange{httpPage}); len(entries) != 0 {
		t.Fatalf("http entries = %+v", entries)
	}
	// https JSON: not a document, no missing verdict.
	jsonPage := page(hv("content-type", "application/json"))
	jsonPage.ResponseBody = `{"ok":true}`
	if entries := Analyze([]models.Exchange{jsonPage}); len(entries) != 0 {
		t.Fatalf("json entries = %+v", entries)
	}
	// No content-type captured: body sniff decides.
	sniff := page()
	sniff.ResponseHeaders = []models.HeaderRecord{}
	if entries := Analyze([]models.Exchange{sniff}); len(entries) != 1 ||
		entries[0].Verdict != VerdictCOOPMissing {
		t.Fatalf("sniff entries = %+v", entries)
	}
}

func TestIsolatedQuiet(t *testing.T) {
	for _, value := range []string{
		"same-origin", "same-origin-allow-popups",
		"Same-Origin; report-to=\"coop\"",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-opener-policy", value)),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictIsolated || entries[0].Loud {
			t.Fatalf("value %q entries = %+v", value, entries)
		}
	}
}

func TestCOEPWithoutCOOPLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-embedder-policy", "require-corp")),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictCOEPWithoutCOOP]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// COEP + unsafe-none COOP co-fires both loud verdicts.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-embedder-policy", "credentialless"),
			hv("cross-origin-opener-policy", "unsafe-none")),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictCOEPWithoutCOOP]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictCOOPUnsafeNone]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	// COEP + isolating COOP: no loud verdict.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-embedder-policy", "require-corp"),
			hv("cross-origin-opener-policy", "same-origin")),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictCOEPWithoutCOOP]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCORPCrossOriginAuthenticatedLoud(t *testing.T) {
	ex := page(hv("cross-origin-opener-policy", "same-origin"),
		hv("cross-origin-resource-policy", "cross-origin"))
	ex.RequestHeaders = []models.HeaderRecord{hp("authorization")}
	by := verdicts(Analyze([]models.Exchange{ex}))
	if e, ok := by[VerdictCORPCrossOriginAuth]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", by)
	}
	// Cookie also counts; no credentials, no verdict.
	ex.RequestHeaders = []models.HeaderRecord{hp("cookie")}
	by = verdicts(Analyze([]models.Exchange{ex}))
	if _, ok := by[VerdictCORPCrossOriginAuth]; !ok {
		t.Fatalf("cookie entries = %+v", by)
	}
	ex.RequestHeaders = []models.HeaderRecord{}
	by = verdicts(Analyze([]models.Exchange{ex}))
	if _, ok := by[VerdictCORPCrossOriginAuth]; ok {
		t.Fatalf("anon entries = %+v", by)
	}
	// Nil request capture: unjudgeable, no verdict.
	ex.RequestHeaders = nil
	by = verdicts(Analyze([]models.Exchange{ex}))
	if _, ok := by[VerdictCORPCrossOriginAuth]; ok {
		t.Fatalf("nil-req entries = %+v", by)
	}
}

func TestPermissionsWildcardLoud(t *testing.T) {
	for _, value := range []string{
		"camera=*",
		"camera=(*)",
		"geolocation=(self *), microphone=(self)",
		"payment=*, usb=(self \"https://pay.example.net\")",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("cross-origin-opener-policy", "same-origin"),
				hv("permissions-policy", value)),
		})
		by := verdicts(entries)
		e, ok := by[VerdictPermissionsWildcard]
		if !ok || !e.Loud || len(e.Features) == 0 {
			t.Fatalf("value %q entries = %+v", value, entries)
		}
	}
	// Scoped grants and non-sensitive wildcards: quiet.
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy",
				"camera=(self), fullscreen=*, geolocation=()")),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictPermissionsWildcard]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestFeaturePolicyLegacyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("feature-policy", "camera 'none'")),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictFeaturePolicyLegacy]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Both headers: not legacy-only.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("feature-policy", "camera 'none'"),
			hv("permissions-policy", "camera=()")),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictFeaturePolicyLegacy]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNilHeadersAndNon2xxSkipped(t *testing.T) {
	ex := page()
	ex.ResponseHeaders = nil
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("nil entries = %+v", entries)
	}
	ex = page(hv("cross-origin-opener-policy", "unsafe-none"))
	ex.Status = 302
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("302 entries = %+v", entries)
	}
}

func TestPresentButValueUnknownNotGuessed(t *testing.T) {
	// COOP present, value not recorded: neither unsafe,
	// isolated, nor missing may be claimed.
	entries := Analyze([]models.Exchange{
		page(hp("cross-origin-opener-policy")),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndSort(t *testing.T) {
	bob := page(hv("cross-origin-opener-policy", "unsafe-none"))
	bob.IdentityLabel = "bob"
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin")),
		page(hv("cross-origin-opener-policy", "unsafe-none")),
		bob,
	})
	if len(entries) != 2 || !entries[0].Loud || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictCOOPUnsafeNone, VerdictCOOPMissing,
		VerdictCOEPWithoutCOOP, VerdictCORPCrossOriginAuth,
		VerdictPermissionsWildcard, VerdictFeaturePolicyLegacy,
		VerdictIsolated,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Features: []string{"camera"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	loud := Entry{Template: "/dashboard", Method: "GET",
		Verdict: VerdictPermissionsWildcard, Loud: true,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Features: []string{"camera"}}
	if d := loud.Detail(); !strings.Contains(d, "signal only") ||
		!strings.Contains(d, "fix") || !strings.Contains(d, "camera") {
		t.Fatalf("loud detail = %s", d)
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
