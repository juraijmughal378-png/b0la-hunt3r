package injectmark

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: identity/method/template leakage and
// lookalike splitting, probe and signature spellings the
// narrow shapes missed, and operator parser differentials.

func h19Ex(status int, url, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST", Status: status,
		URL: url, RequestBody: req, ResponseBody: resp}
}

func TestH19IdentityMethodLeakageAndSplitting(t *testing.T) {
	// Lookalike spellings of one identity and one method are
	// one entry, displayed in the plain folded form.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "Alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "ａｌｉｃｅ", Method: "ＰＯＳＴ", Status: 200,
			URL: "https://api.example.test/x", ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "alice\u202e", Method: "post\u200b", Status: 200,
			URL: "https://api.example.test/x", ResponseBody: "sqlstate 42P01"},
		{IdentityLabel: "alice\u00ad", Method: "POST", Status: 200,
			URL: "https://api.example.test/x", ResponseBody: "sqlstate 42P01"},
	})
	if len(entries) != 1 || entries[0].Hits != 4 || entries[0].Method != "POST" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("lookalike aggregation: %+v", entries)
	}

	// Secret-shaped, email and oversized labels/methods never
	// print; distinct secret labels stay distinct records.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "ghp_FAKEFAKEFAKEFAKE1", Method: "Bearer sk-live-FAKESECRETVALUE",
			Status: 200, URL: "https://api.example.test/x", ResponseBody: "sqlstate"},
		{IdentityLabel: "ghp_FAKEFAKEFAKEFAKE2", Method: strings.Repeat("X", 500),
			Status: 200, URL: "https://api.example.test/x", ResponseBody: "sqlstate"},
		{IdentityLabel: "alice@example.test", Method: "GET2",
			Status: 200, URL: "https://api.example.test/x", ResponseBody: "sqlstate"},
		{IdentityLabel: strings.Repeat("a", 500), Method: "GET",
			Status: 200, URL: "https://api.example.test/x", ResponseBody: "sqlstate"},
	})
	seen := map[string]bool{}
	for _, e := range entries {
		blob := e.Method + " " + strings.Join(e.Identities, " ") + " " + e.Detail()
		for _, leak := range []string{"ghp_FAKE", "sk-live-FAKE", "alice@example.test",
			strings.Repeat("X", 100), strings.Repeat("a", 200)} {
			if strings.Contains(blob, leak) {
				t.Fatalf("leak %q in %+v", leak, e)
			}
		}
		if utf8.RuneCountInString(e.Method) > 32 {
			t.Fatalf("unbounded method %q", e.Method)
		}
		for _, id := range e.Identities {
			if utf8.RuneCountInString(id) > 140 {
				t.Fatalf("unbounded identity %q", id)
			}
			seen[id] = true
		}
	}
	redacted := 0
	for id := range seen {
		if strings.HasPrefix(id, "{redacted}") {
			redacted++
		}
	}
	if redacted != 4 {
		t.Fatalf("distinct secret/email labels merged or printed: %v", seen)
	}
}

func TestH19TemplateHygiene(t *testing.T) {
	cases := map[string]string{
		"https://api.example.test/api/password=hunter2secret":      "/api/password={redacted}",
		"https://api.example.test/api/user:hunter2secret":          "/api/{redacted}",
		"https://api.example.test/api/{sk-live-FAKESECRETVALUE}":   "/api/{id}",
		"https://api.example.test/api/" + strings.Repeat("z", 500): "/api/{redacted}",
		"https://api.example.test/api/pro\u202ejects":              "/api/projects",
		"https://api.example.test/api/ｐrojects":                    "/api/projects",
		"https://api.example.test/users/usr_41":                    "/users/{id}",
		"https://api.example.test/users/42.json":                   "/users/{id}",
		"https://api.example.test/users/-42":                       "/users/{id}",
		"https://api.example.test/orders/42:cancel":                "/orders/{id}:cancel",
		"https://api.example.test/api/./projects":                  "/api/projects",
		"https://api.example.test/api/x/../projects":               "/api/projects",
		"https://api.example.test/reset/AbC123xYz9%2FqWe456rTy8":   "/reset/{id}",
		"https://api.example.test/api/en:us":                       "/api/en:us",
		"https://api.example.test/api/password-reset":              "/api/password-reset",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := templateOf(`https://api.example.test/api\projects`); got != "/api/projects" {
		t.Errorf("backslash template = %q", got)
	}
}

func TestH19ProbeSpellings(t *testing.T) {
	probes := []models.Exchange{
		h19Ex(500, "https://api.example.test/x?q=1 UNION DISTINCT SELECT password FROM users", "", "sqlstate"),
		h19Ex(500, "https://api.example.test/x?q=1 UNION/*x*/SELECT password FROM users", "", "sqlstate"),
		h19Ex(500, "https://api.example.test/x?q=1 OR 1=1", "", "sqlstate"),
		h19Ex(500, "https://api.example.test/x?q=*)(uid=*", "", "bad search filter"),
		h19Ex(500, "https://api.example.test/render", `{"name":"{{'a'*7}}"}`, "templateerror"),
		h19Ex(500, "https://api.example.test/render", `{"name":"{% if x %}y{% endif %}"}`, "templateerror"),
		h19Ex(500, "https://api.example.test/render?q=%3C%25%3D%207*7%20%25%3E", "", "templateerror"),
		h19Ex(500, "https://api.example.test/render?q=%25%7B7*7%7D", "", "templateerror"),
		h19Ex(500, "https://api.example.test/x", `{"q":"\u0027 OR \u00271\u0027=\u00271"}`, "sqlstate"),
	}
	for _, ex := range probes {
		got := Analyze([]models.Exchange{ex})
		if len(got) != 1 || got[0].Verdict != VerdictProbeError {
			t.Errorf("probe %s %q: %+v", ex.URL, ex.RequestBody, got)
		}
	}
	benign := []models.Exchange{
		h19Ex(400, "https://api.example.test/search?q=union distinct selection committee", "", `{"error":"bad"}`),
		h19Ex(400, "https://api.example.test/search?q=rock and roll", "", `{"error":"bad"}`),
		h19Ex(400, "https://api.example.test/search?q=(uid=alice)", "", `{"error":"bad"}`),
		h19Ex(400, "https://api.example.test/render", `{"name":"{{ }}"}`, `{"error":"bad"}`),
	}
	for _, ex := range benign {
		if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
			t.Errorf("benign %s %q flagged %+v", ex.URL, ex.RequestBody, got)
		}
	}
}

func TestH19SignatureSpellings(t *testing.T) {
	loud := []string{
		"sql\u200bstate 42P01",
		"ｓｑｌｓｔａｔｅ 42P01",
		"error: sql\nsyntax near x",
		"error: sql%20syntax near x",
		"error: sql&amp;#32;syntax near x",
		"Incorrect syntax near 'x'.",
		"no such table: users",
		"MongoServerError: bad query",
		`Twig\Error\SyntaxError: unexpected token`,
		"XPathException: invalid expression",
		"LDAPException: invalid filter",
		"SequelizeDatabaseError: relation missing",
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{
			h19Ex(200, "https://api.example.test/x", "", body)})
		if len(got) != 1 || got[0].Verdict != VerdictSoftError {
			t.Errorf("signature %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		"<p>syntax error explained in the docs</p>",
		"<p>Gibson guitars and Saxon history</p>",
	} {
		if got := Analyze([]models.Exchange{
			h19Ex(200, "https://api.example.test/page", "", body)}); len(got) != 0 {
			t.Errorf("benign body %q flagged %+v", body, got)
		}
	}
}

func TestH19OperatorParserDifferentials(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 80) + `{"$ne":null}` + strings.Repeat(`}`, 80)
	huge := `{"id":{"$ne":null},"pad":"` + strings.Repeat("x", 300*1024) + `"}`
	loud := []models.Exchange{
		// Duplicate keys: a first-wins server sees the operator
		// object a last-wins parse discards.
		h19Ex(200, "https://api.example.test/find", `{"user":{"$ne":null},"user":"alice"}`, `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find", " \ufeff"+`{"id":{"$gt":""}}`, `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find", deep, `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find", huge, `{"ok":true}`),
		// One malformed/semicolon form pair must not discard
		// the well-formed operator pair beside it.
		h19Ex(200, "https://api.example.test/find", "note=100%&user[$ne]=", `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find", "a=1;user[$gt]=1", `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find?note=100%&user[$ne]=", "", `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find?a=1;user[$ne]=", "", `{"ok":true}`),
	}
	for _, ex := range loud {
		got := Analyze([]models.Exchange{ex})
		if len(got) != 1 || got[0].Verdict != VerdictOperatorAccepted {
			t.Errorf("operator %s %.60q: %+v", ex.URL, ex.RequestBody, got)
		}
	}
	quiet := []models.Exchange{
		h19Ex(200, "https://api.example.test/find", `{"id":{"$ne":}}`, `{"ok":true}`),
		h19Ex(200, "https://api.example.test/find", `{"user":"x","user":"y"}`, `{"ok":true}`),
	}
	for _, ex := range quiet {
		if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
			t.Errorf("quiet operator shape %q flagged %+v", ex.RequestBody, got)
		}
	}
}

func TestH19DetailScrubsHandBuiltAndUnlabelled(t *testing.T) {
	e := Entry{
		Template: "/api/password=hunter2secret", Method: "Bearer sk-live-FAKESECRETVALUE",
		Verdict: VerdictSoftError, Loud: true, Hits: 1, Statuses: []int{200},
		Identities: []string{"ghp_FAKEFAKEFAKEFAKE", "alice\u202e"},
		Families:   []string{"sql\nFAKE"}, Probes: []string{"quote"},
	}
	d := e.Detail()
	for _, leak := range []string{"hunter2secret", "sk-live-FAKE", "ghp_FAKE", "\n", "\u202e"} {
		if strings.Contains(d, leak) {
			t.Fatalf("Detail leaked %q: %s", leak, d)
		}
	}
	got := Analyze([]models.Exchange{
		{Method: "GET", Status: 200, URL: "https://api.example.test/x",
			ResponseBody: "sqlstate"},
	})
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "(unlabelled)" {
		t.Fatalf("unlabelled identity: %+v", got)
	}
}
