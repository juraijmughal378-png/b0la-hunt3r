package loginform

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: secret-shaped identity/method/host/
// template material must never print, lookalike spellings
// aggregate, host canonicalisation matches the browser
// (punycode, unicode dots, fullwidth, trailing dots), an
// unparseable action falls back to the document URL, and
// non-http(s) action schemes are loud.

func h19Page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func h19Verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

const h19CleanForm = `<form method="post" action="/login">` +
	`<input type="password" autocomplete="off"></form>`

func TestH19IdentityMethodLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "ghp_fakesecretvalue123456", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: "alice sk-live-fakesecretvalue", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: "alice@example.test", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: strings.Repeat("a", 500), Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	d := entries[0].Detail()
	for _, leak := range []string{"ghp_", "sk-live", "alice@example.test",
		strings.Repeat("a", 200)} {
		if strings.Contains(d, leak) {
			t.Fatalf("detail leaked %q: %q", leak, d)
		}
	}
	// Distinct secret labels stay distinct records.
	if len(entries[0].Identities) != 4 {
		t.Fatalf("identities merged: %+v", entries[0].Identities)
	}

	// Lookalike spellings of one identity aggregate; an
	// invisible-only label mints no identity.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "Alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: "ａlice", Method: "ＧＥＴ", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: "alice\u200b\u202e", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: "аlice", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
		{IdentityLabel: "\u200b\u202e", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: h19CleanForm},
	})
	if len(entries) != 1 || entries[0].Hits != 5 || entries[0].Method != "GET" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("lookalike aggregation: %+v", entries)
	}

	// A credential recorded as the method never prints.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "Bearer sk-live-fakesecretvalue",
			Status: 200, URL: "https://app.example.test/login",
			ResponseBody: h19CleanForm},
		{IdentityLabel: "alice", Method: strings.Repeat("X", 500),
			Status: 200, URL: "https://app.example.test/login",
			ResponseBody: h19CleanForm},
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "sk-live") ||
			strings.Contains(e.Detail(), strings.Repeat("X", 100)) {
			t.Fatalf("method leaked: %+v", e)
		}
	}
}

func TestH19TemplateHostAndDetailLeakage(t *testing.T) {
	body := `<form method="post" action="https://sk-live-fakesecret.example.net/x">` +
		`<input type="password" value="hunter2secretvalue" autocomplete="off"></form>`
	entries := Analyze([]models.Exchange{
		h19Page("https://app.example.test/password=hunter2secretvalue", body),
		h19Page("https://app.example.test/{sk-live-fakesecret}", h19CleanForm),
		h19Page("https://app.example.test/lo\u202egin", h19CleanForm),
		h19Page("https://app.example.test/ｌogin", h19CleanForm),
		h19Page("https://app.example.test/"+strings.Repeat("a", 500), h19CleanForm),
	})
	for _, e := range entries {
		d := e.Detail()
		for _, leak := range []string{"hunter2secretvalue", "sk-live",
			"\u202e", strings.Repeat("a", 200)} {
			if strings.Contains(d, leak) || strings.Contains(e.Template, leak) {
				t.Fatalf("leaked %q in %+v", leak, e)
			}
		}
		for _, h := range e.Hosts {
			if strings.Contains(h, "sk-live") {
				t.Fatalf("host leaked: %+v", e)
			}
		}
	}
	// The bidi/fullwidth login spellings aggregate with /login.
	found := false
	for _, e := range entries {
		if e.Template == "/login" && e.Hits == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("login spellings did not aggregate: %+v", entries)
	}
	// Cross-origin still fires for the token-subdomain host.
	if _, ok := h19Verdicts(entries)[VerdictCrossOriginAction]; !ok {
		t.Fatalf("token host not cross-origin: %+v", entries)
	}

	// A hand-built entry cannot leak through Detail either.
	e := Entry{Template: "/x/password=hunter2secretvalue", Method: "Bearer sk-live-fake",
		Verdict: VerdictCrossOriginAction, Hits: 1, Statuses: []int{200},
		Identities: []string{"ghp_fakesecretvalue123456"},
		Hosts:      []string{"sk-live-fakesecret.example.net"}}
	d := e.Detail()
	for _, leak := range []string{"hunter2secretvalue", "sk-live", "ghp_"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaked %q: %q", leak, d)
		}
	}
}

func TestH19HostCanonicalisation(t *testing.T) {
	quiet := []struct{ page, action string }{
		// Punycode and unicode spellings are one host.
		{"https://bücher.example.test/login", "https://xn--bcher-kva.example.test/login"},
		{"https://xn--bcher-kva.example.test/login", "https://bücher.example.test/login"},
		// Unicode label separators and fullwidth host letters.
		{"https://app.example.test/login", "https://app。example。test/login"},
		{"https://app.example.test/login", "https://ａpp.example.test/login"},
		// Repeated trailing dots.
		{"https://app.example.test/login", "https://app.example.test../login"},
		// Scheme upgrade to the same host is not harvesting.
		{"http://app.example.test/login", "https://app.example.test/login"},
		{"https://app.example.test/login", "https://app.example.test:000443/login"},
	}
	for _, tc := range quiet {
		body := `<form method="post" action="` + tc.action + `">` +
			`<input type="password" autocomplete="off"></form>`
		by := h19Verdicts(Analyze([]models.Exchange{h19Page(tc.page, body)}))
		if _, ok := by[VerdictCrossOriginAction]; ok {
			t.Errorf("page %s action %s convicted cross-origin: %+v",
				tc.page, tc.action, by)
		}
	}
	// Downgrade to the same host is downgrade, not cross-origin.
	by := h19Verdicts(Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<form method="post" action="http://app.example.test/login">`+
			`<input type="password" autocomplete="off"></form>`)}))
	if _, ok := by[VerdictActionDowngrade]; !ok {
		t.Fatalf("downgrade missing: %+v", by)
	}
	if _, ok := by[VerdictCrossOriginAction]; ok {
		t.Fatalf("same-host downgrade counted cross-origin: %+v", by)
	}
	// A different port on the same scheme/host is another origin.
	for _, action := range []string{
		"https://app.example.test:8443/login",
		"https://app.example.test:0/login",
	} {
		body := `<form method="post" action="` + action + `">` +
			`<input type="password" autocomplete="off"></form>`
		by := h19Verdicts(Analyze([]models.Exchange{
			h19Page("https://app.example.test/login", body)}))
		if _, ok := by[VerdictCrossOriginAction]; !ok {
			t.Errorf("action %s not cross-origin: %+v", action, by)
		}
	}
}

func TestH19InvalidActionFallbackAndSchemes(t *testing.T) {
	// An action a browser cannot parse (port out of range)
	// falls back to the document URL: no downgrade.
	by := h19Verdicts(Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<form method="post" action="http://evil.example.net:99999/x">`+
			`<input type="password" autocomplete="off"></form>`)}))
	for _, e := range by {
		if e.Loud {
			t.Fatalf("invalid action convicted: %+v", by)
		}
	}
	// The same fallback on an http page posts over http.
	by = h19Verdicts(Analyze([]models.Exchange{h19Page(
		"http://app.example.test/login",
		`<form method="post" action="http://[::1">`+
			`<input type="password" autocomplete="off"></form>`)}))
	if _, ok := by[VerdictPasswordOverHTTP]; !ok {
		t.Fatalf("http fallback not loud: %+v", by)
	}
	// Non-http(s) action schemes send credentials to a
	// handler or another protocol: loud, address not printed.
	for _, action := range []string{
		"mailto:collector@example.net", "ftp://evil.example.net/x",
		"file:///tmp/x", "blob:https://evil.example.net/id",
		"about:blank",
	} {
		body := `<form method="post" action="` + action + `">` +
			`<input type="password" autocomplete="off"></form>`
		entries := Analyze([]models.Exchange{
			h19Page("https://app.example.test/login", body)})
		by := h19Verdicts(entries)
		e, ok := by[VerdictScriptAction]
		if !ok || !e.Loud {
			t.Errorf("action %s not loud script-action: %+v", action, by)
		}
		if _, ok := by[VerdictCrossOriginAction]; ok {
			t.Errorf("action %s double-counted cross-origin: %+v", action, by)
		}
		for _, en := range entries {
			if strings.Contains(en.Detail(), "collector@example.net") {
				t.Errorf("action %s leaked address: %q", action, en.Detail())
			}
		}
	}
	// A javascript: base does not retarget relative actions.
	by = h19Verdicts(Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<base href="javascript:steal()"><form method="post" action="login">`+
			`<input type="password" autocomplete="off"></form>`)}))
	for _, e := range by {
		if e.Loud {
			t.Fatalf("javascript base convicted: %+v", by)
		}
	}
	// Non-http(s) pages and out-of-range page ports are not
	// judged at all.
	for _, page := range []string{
		"ftp://app.example.test/login", "//app.example.test/login",
		"https://app.example.test:99999/login",
	} {
		if got := Analyze([]models.Exchange{h19Page(page, h19CleanForm)}); len(got) != 0 {
			t.Errorf("page %s judged: %+v", page, got)
		}
	}
}

func TestH19FormAssociationContentTypeAndHosts(t *testing.T) {
	// The first element with an id owns form= references:
	// a div before the form means the control has no owner.
	body := `<div id="f"></div>` +
		`<form id="f" method="post" action="https://evil.example.net/x"></form>` +
		`<input form="f" type="password" autocomplete="off">`
	if got := Analyze([]models.Exchange{
		h19Page("https://app.example.test/login", body)}); len(got) != 0 {
		t.Fatalf("shadowed form id convicted: %+v", got)
	}

	// A form shape inside a JSON/plain-text response is
	// data, not a page; html and uncaptured headers judge.
	for _, tc := range []struct {
		ct   string
		want bool
	}{
		{"application/json", false},
		{"text/plain; charset=utf-8", false},
		{"text/html; charset=utf-8", true},
		{"application/xhtml+xml", true},
		{"", true},
	} {
		ex := h19Page("https://app.example.test/login",
			`<form method="get"><input type="password"></form>`)
		if tc.ct != "" {
			ex.ResponseHeaders = []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: tc.ct}}
		}
		got := Analyze([]models.Exchange{ex})
		if (len(got) > 0) != tc.want {
			t.Errorf("content-type %q entries = %+v, want judged=%v",
				tc.ct, got, tc.want)
		}
	}

	// Every submitter host for one verdict is recorded,
	// with one hit for the form.
	body = `<form method="post" action="https://a.example.net/x">` +
		`<input type="password" autocomplete="off">` +
		`<button formaction="https://b.example.net/x">go</button></form>`
	by := h19Verdicts(Analyze([]models.Exchange{
		h19Page("https://app.example.test/login", body)}))
	e, ok := by[VerdictCrossOriginAction]
	if !ok || e.Hits != 1 || len(e.Hosts) != 2 {
		t.Fatalf("submitter hosts: %+v", by)
	}
}

func TestH19EnumeratedShapesPinned(t *testing.T) {
	// Input autocomplete="on" overrides a form-level off.
	by := h19Verdicts(Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<form method="post" autocomplete="off">`+
			`<input type="password" autocomplete="on"></form>`)}))
	if _, ok := by[VerdictAutocompleteOn]; !ok {
		t.Fatalf("autocomplete on not flagged: %+v", by)
	}
	// Enumerated type is not trimmed: " password " is text.
	if got := Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<form method="get"><input type=" password "></form>`)}); len(got) != 0 {
		t.Fatalf("padded type convicted: %+v", got)
	}
	// An invalid button type defaults to submit, so its
	// formaction is a real submission.
	by = h19Verdicts(Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<form method="post" action="/login">`+
			`<input type="password" autocomplete="off">`+
			`<button type="button " formaction="https://evil.example.net/x">go</button></form>`)}))
	if _, ok := by[VerdictCrossOriginAction]; !ok {
		t.Fatalf("invalid button type not submitter: %+v", by)
	}
	// An invalid input type is text, never a submitter.
	by = h19Verdicts(Analyze([]models.Exchange{h19Page(
		"https://app.example.test/login",
		`<form method="post" action="/login">`+
			`<input type="password" autocomplete="off">`+
			`<input type="submit " formaction="https://evil.example.net/x"></form>`)}))
	if _, ok := by[VerdictCrossOriginAction]; ok {
		t.Fatalf("invalid input type convicted submitter: %+v", by)
	}
}
