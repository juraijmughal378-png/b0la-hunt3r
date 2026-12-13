package jsonpguard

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

func exchange(url, contentType, body string) models.Exchange {
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: url, Status: 200, ResponseBody: body}
	if contentType != "" {
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: contentType},
		}
	}
	return ex
}

func TestCallbackJavaScriptLoud(t *testing.T) {
	for _, ct := range []string{
		"application/javascript", "text/javascript; charset=utf-8",
		"application/ecmascript",
	} {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test/api/widgets?callback=cb1",
				ct, `cb1({"ok":true})`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJavaScript ||
			!entries[0].Loud || entries[0].Params[0] != "callback" {
			t.Fatalf("ct %s entries = %+v", ct, entries)
		}
	}
	// JS content type counts even without reflection.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?jsonp=cb1",
			"application/javascript", `var x = 1;`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJavaScript {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCallbackReflectedLoud(t *testing.T) {
	for _, body := range []string{
		`cb1({"ok":true})`,
		"  cb1 ({\"ok\":true});",
		`/**/cb1({"ok":true})`,
	} {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test/api/widgets?callback=cb1",
				"text/plain", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected ||
			!entries[0].Loud {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
		if d := entries[0].Detail(); strings.Contains(d, "cb1") {
			t.Fatalf("detail prints callback value: %s", d)
		}
	}
	// Reflected with JS content type reports javascript
	// only (one loud verdict per piece of evidence).
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/javascript", `cb1({"ok":true})`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictCallbackReflected]; ok {
		t.Fatalf("entries = %+v", entries)
	}
	// Non-identifier callback value is not a call shape.
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=alert(1)//",
			"text/plain", `alert(1)//({"ok":true})`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCallbackJSONQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/json", `{"ok":true}`),
		// No content-type captured: body shape decides.
		exchange("https://app.example.test/api/widgets?cb=cb2",
			"", `[{"ok":true}]`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictCallbackJSON]
	if !ok || e.Loud || e.Hits != 2 || len(e.Params) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCallbackSensitiveLoudCoFires(t *testing.T) {
	for _, path := range []string{
		"/api/account", "/profile", "/orders/order",
		"/invoice/42", "/user/me", "/admin/panel",
		"/me", "/settings/security", "/account-settings",
	} {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test"+path+"?_callback=cb1",
				"application/javascript", `cb1({"ok":true})`),
		})
		by := verdicts(entries)
		e, ok := by[VerdictCallbackSensitive]
		if !ok || !e.Loud {
			t.Fatalf("path %s entries = %+v", path, entries)
		}
		if _, ok := by[VerdictCallbackJavaScript]; !ok {
			t.Fatalf("path %s entries = %+v", path, entries)
		}
	}
	// Sensitive path with plain JSON: sensitive still
	// loud, shape quiet.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/account?callback=cb1",
			"application/json", `{"ok":true}`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictCallbackSensitive]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictCallbackJSON]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// "me" inside another word is not the /me endpoint.
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/remember-me?callback=cb1",
			"application/json", `{"ok":true}`),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictCallbackSensitive]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNoCallbackAndNon2xxIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?page=2",
			"application/javascript", `cb1({"ok":true})`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	ex := exchange("https://app.example.test/api/account?callback=cb1",
		"application/javascript", `cb1({"ok":true})`)
	ex.Status = 404
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	// Panel 2026-12-13: callback answered as text/html
	// is its own loud verdict even when not reflected.
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"text/html", `<html>hi</html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackHTML {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndSort(t *testing.T) {
	bob := exchange("https://app.example.test/api/widgets?callback=cb9",
		"application/javascript", `cb9({"ok":true})`)
	bob.IdentityLabel = "bob"
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/json", `{"ok":true}`),
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/javascript", `cb1({"ok":true})`),
		bob,
	})
	if len(entries) != 2 || !entries[0].Loud || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictCallbackJavaScript, VerdictCallbackReflected,
		VerdictCallbackJSON, VerdictCallbackSensitive,
	} {
		e := Entry{Template: "/api/widgets", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Params: []string{"callback"}}
		if d := e.Detail(); !strings.Contains(d, "/api/widgets") ||
			!strings.Contains(d, "callback") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	loud := Entry{Template: "/api/widgets", Method: "GET",
		Verdict: VerdictCallbackJavaScript, Loud: true,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Params: []string{"callback"}}
	if d := loud.Detail(); !strings.Contains(d, "signal only") ||
		!strings.Contains(d, "fix") {
		t.Fatalf("loud detail = %s", d)
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
