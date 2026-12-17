package injectmark

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32: operator keys in query/form shapes with exact case,
// signature marker boundaries, probe scope (no userinfo/host),
// wider probe spellings, and identity/method/template hygiene.

func w32Ex(status int, url, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST", Status: status,
		URL: url, RequestBody: req, ResponseBody: resp}
}

func TestWave32OperatorQueryFormAndCase(t *testing.T) {
	loud := []models.Exchange{
		w32Ex(200, "https://api.example.test/find?user[$ne]=", "", `{"ok":true}`),
		w32Ex(200, "https://api.example.test/find?user%5B%24gt%5D=", "", `{"ok":true}`),
		w32Ex(200, "https://api.example.test/find", "user[$where]=sleep(1)", `{"ok":true}`),
		w32Ex(200, "https://api.example.test/find", "$ne=null", `{"ok":true}`),
	}
	for _, ex := range loud {
		got := Analyze([]models.Exchange{ex})
		if len(got) != 1 || got[0].Verdict != VerdictOperatorAccepted {
			t.Errorf("operator shape %s %q: %+v", ex.URL, ex.RequestBody, got)
		}
	}
	// Mongo operators are case-sensitive; lookalikes are not keys.
	quiet := []models.Exchange{
		w32Ex(200, "https://api.example.test/find", `{"user":{"$NE":null}}`, `{"ok":true}`),
		w32Ex(200, "https://api.example.test/find?user[$network]=lan", "", `{"ok":true}`),
		w32Ex(200, "https://api.example.test/find?q=$ne", "", `{"ok":true}`),
	}
	for _, ex := range quiet {
		if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
			t.Errorf("operator lookalike %s %q flagged %+v", ex.URL, ex.RequestBody, got)
		}
	}
}

func TestWave32SignatureMarkerBoundaries(t *testing.T) {
	quiet := []string{
		`<p>Our notsqlstate tooling and sqlstates explained</p>`,
		`<p>mytemplateerrorhandler renders pages</p>`,
		`<p>Gibson and Saxon and bsonville</p>`,
		`<p>Read about mysql_fetching in this tutorial index</p>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{
			w32Ex(200, "https://api.example.test/page", "", body)}); len(got) != 0 {
			t.Errorf("embedded marker flagged %q: %+v", body, got)
		}
	}
	loud := []string{
		"SQLSTATE[42P01] undefined table",
		"jinja2.exceptions.TemplateSyntaxError: unexpected end",
		"ORA-00942: table or view does not exist",
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{w32Ex(200, "https://api.example.test/x", "", body)})
		if len(got) != 1 || got[0].Verdict != VerdictSoftError {
			t.Errorf("real signature %q: %+v", body, got)
		}
	}
}

func TestWave32ProbeScopeExcludesUserinfoHost(t *testing.T) {
	// Probe-shaped credentials/host text never reaches a query.
	ex := w32Ex(500, "https://user:'%20OR%20'1'='1@api.example.test/x", "", "sqlstate 42P01")
	if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
		t.Fatalf("userinfo probe flagged %+v", got)
	}
	// The same shape in the query still counts, secret-free.
	ex = w32Ex(500, "https://api.example.test/x?q=' OR '1'='1&token=secretpw", "", "sqlstate 42P01")
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Verdict != VerdictProbeError ||
		strings.Contains(got[0].Detail(), "secretpw") {
		t.Fatalf("query probe: %+v", got)
	}
}

func TestWave32ProbeSpellings(t *testing.T) {
	probes := []string{
		"https://api.example.test/x?q=1 UNION/**/SELECT password FROM users",
		"https://api.example.test/x?q=1 UNION(SELECT 1)",
		"https://api.example.test/x?q=admin'%23",
		"https://api.example.test/x?q=%23{7*7}",
		"https://api.example.test/x?q=1; DROP TABLE users",
	}
	for _, url := range probes {
		got := Analyze([]models.Exchange{w32Ex(500, url, "", "sqlstate 42P01")})
		if len(got) != 1 || got[0].Verdict != VerdictProbeError {
			t.Errorf("probe spelling %s: %+v", url, got)
		}
	}
	// Benign prose/search shapes stay quiet even with a signature
	// absent (refused) — and a lone apostrophe name is not a probe.
	benign := w32Ex(400, "https://api.example.test/search?q=O'Brien union jack select committee", "", `{"error":"bad"}`)
	if got := Analyze([]models.Exchange{benign}); len(got) != 0 {
		t.Fatalf("benign search flagged %+v", got)
	}
}

func TestWave32IdentityMethodTemplateDeterminism(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " post\n", Status: 200,
			URL:         "https://user:secretpw@api.example.test/find%0aforged?token=secretpw",
			RequestBody: `{"id":{"$ne":null}}`, ResponseBody: `{"ok":true}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/findforged",
			RequestBody: `{"id":{"$ne":null}}`, ResponseBody: `{"ok":true}`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 1 ||
		entries[0].Method != "POST" || strings.Contains(entries[0].Detail(), "secretpw") ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("hygiene/aggregation: %+v", entries)
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %#v", got)
	}
	input := []models.Exchange{
		w32Ex(200, "https://api.example.test/b", `{"id":{"$ne":null}}`, `{"ok":true}`),
		w32Ex(200, "https://api.example.test/a", "", "sqlstate"),
	}
	if !reflect.DeepEqual(Analyze(input), Analyze([]models.Exchange{input[1], input[0]})) {
		t.Fatal("order-dependent output")
	}
	// Malformed inputs do not panic.
	_ = Analyze([]models.Exchange{w32Ex(200, "://bad", "\xff{{", "\xff")})
}
