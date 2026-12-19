package methodoverride

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func h19Ex(label, method, url, body string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: url, Status: status, RequestBody: body}
}

func h19Rendered(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Method + " " + e.Template + " " + e.Verdict + " " +
			strings.Join(e.Identities, ",") + " " + strings.Join(e.Carriers, ",") +
			" " + strings.Join(e.Targets, ",") + " " + e.Detail() + "\n")
	}
	return b.String()
}

// Secret/email/long/bidi identity labels must never print,
// distinct secret labels must not merge, and lookalike
// spellings of one identity must aggregate.
func TestH19IdentityLeakageAndFolding(t *testing.T) {
	u := "https://api.example.test/orders/42?_method=DELETE"
	entries := Analyze([]models.Exchange{
		h19Ex("ghp_1234567890abcdefghij", "GET", u, "", 200),
		h19Ex("alice@example.test", "GET", u, "", 200),
		h19Ex("alice sk-live-1234567890abcdef", "GET", u, "", 200),
		h19Ex(strings.Repeat("x", 500), "GET", u, "", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	rendered := h19Rendered(entries)
	for _, secret := range []string{"ghp_", "alice@example.test", "sk-live-", strings.Repeat("x", 200), "\u202e"} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("identity leaked %q: %s", secret, rendered)
		}
	}
	if len(entries[0].Identities) != 4 {
		t.Fatalf("distinct secret labels merged: %+v", entries[0].Identities)
	}
	// Lookalike twins are one identity.
	entries = Analyze([]models.Exchange{
		h19Ex("Alice", "GET", u, "", 200),
		h19Ex("ａｌｉｃｅ", "GET", u, "", 200),
		h19Ex("alice\u200b\u202e", "GET", u, "", 200),
		h19Ex("аlice", "GET", u, "", 200), // Cyrillic а
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 || entries[0].Hits != 4 {
		t.Fatalf("lookalike identities split: %+v", entries)
	}
	if strings.Contains(h19Rendered(entries), "\u202e") {
		t.Fatalf("bidi survived: %s", h19Rendered(entries))
	}
}

// A credential recorded as the method must not print (the
// refused and safe-tunnel verdicts accept any outer verb),
// and a fullwidth safe verb is still the safe verb.
func TestH19MethodLeakageAndFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		h19Ex("alice", "Bearer sk-live-1234567890abcdef",
			"https://api.example.test/orders/42?_method=DELETE", "", 403),
		h19Ex("alice", strings.Repeat("M", 500),
			"https://api.example.test/orders/42?_method=GET", "", 200),
	})
	rendered := h19Rendered(entries)
	if strings.Contains(rendered, "sk-live-") || strings.Contains(rendered, strings.Repeat("M", 100)) {
		t.Fatalf("method leaked: %s", rendered)
	}
	for _, method := range []string{"ＧＥＴ", "G\u200bET", "get"} {
		got := Analyze([]models.Exchange{
			h19Ex("alice", method, "https://api.example.test/orders/42?_method=DELETE", "", 200),
		})
		if len(got) != 1 || got[0].Verdict != VerdictMutatingTunnel || got[0].Method != "GET" {
			t.Fatalf("method %q: %+v, want loud GET mutating tunnel", method, got)
		}
	}
}

// Template segments: param-wrapped, credential-pair and
// oversized segments must not print; ID spellings fold to
// {id} so one route aggregates; benign pairs stay.
func TestH19TemplateHygiene(t *testing.T) {
	secretSegs := []string{
		"{sk-live-1234567890abcdef}",
		"password=hunter2secretvalue",
		"user:hunter2secretvalue",
		strings.Repeat("a", 500),
		"pro\u202ejects",
	}
	for _, seg := range secretSegs {
		entries := Analyze([]models.Exchange{
			h19Ex("alice", "GET", "https://api.example.test/api/"+seg+"?_method=DELETE", "", 200),
		})
		if len(entries) != 1 {
			t.Fatalf("segment %q: %+v", seg, entries)
		}
		rendered := h19Rendered(entries)
		for _, leak := range []string{"sk-live-", "hunter2secretvalue", strings.Repeat("a", 200), "\u202e"} {
			if strings.Contains(rendered, leak) {
				t.Fatalf("segment %q leaked %q: %s", seg, leak, rendered)
			}
		}
	}
	// ID spellings of one route aggregate.
	var exchanges []models.Exchange
	for _, id := range []string{"42", "usr_41", "doc-9", "-42", "４２", "{550e8400-e29b-41d4-a716-446655440000}"} {
		exchanges = append(exchanges, h19Ex("alice", "GET",
			"https://api.example.test/orders/"+id+"?_method=DELETE", "", 200))
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Template != "/orders/{id}" || entries[0].Hits != len(exchanges) {
		t.Fatalf("ID spellings split/leaked: %+v", entries)
	}
	// Colon custom-method and extension spellings keep
	// their sub-action, with the ID folded.
	for id, want := range map[string]string{"42:cancel": "/orders/{id}:cancel", "42.json": "/orders/{id}.json"} {
		got := Analyze([]models.Exchange{h19Ex("alice", "GET",
			"https://api.example.test/orders/"+id+"?_method=DELETE", "", 200)})
		if len(got) != 1 || got[0].Template != want {
			t.Fatalf("id %q template = %+v, want %s", id, got, want)
		}
	}
	// Benign structure survives.
	entries = Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/en:us/password-reset?_method=DELETE", "", 200),
	})
	if len(entries) != 1 || entries[0].Template != "/en:us/password-reset" {
		t.Fatalf("benign template folded: %+v", entries)
	}
}

// Carriers frameworks read that were missed: BOM form body,
// LF-only and single-quoted multipart, XML attributes /
// namespace / CDATA, underscore header spelling, an override
// header on OPTIONS (a safe verb), and a _method query on a
// URL whose path escape is malformed.
func TestH19CarrierShapes(t *testing.T) {
	cases := []struct {
		name string
		ex   models.Exchange
	}{
		{"bom form", h19Ex("alice", "POST", "https://api.example.test/orders/42", "\ufeff_method=DELETE", 200)},
		{"lf multipart", h19Ex("alice", "POST", "https://api.example.test/orders/42",
			"--b\nContent-Disposition: form-data; name=\"_method\"\n\nDELETE\n--b--\n", 200)},
		{"single-quote multipart", h19Ex("alice", "POST", "https://api.example.test/orders/42",
			"--b\r\nContent-Disposition: form-data; name='_method'\r\n\r\nDELETE\r\n--b--\r\n", 200)},
		{"spaced multipart name", h19Ex("alice", "POST", "https://api.example.test/orders/42",
			"--b\r\nContent-Disposition: form-data; name = \"_method\"\r\n\r\nDELETE\r\n--b--\r\n", 200)},
		{"xml attribute", h19Ex("alice", "POST", "https://api.example.test/orders/42",
			`<order><_method type="verb">DELETE</_method></order>`, 200)},
		{"xml namespace", h19Ex("alice", "POST", "https://api.example.test/orders/42",
			`<order><x:_method>DELETE</x:_method></order>`, 200)},
		{"xml cdata", h19Ex("alice", "POST", "https://api.example.test/orders/42",
			`<order><_method><![CDATA[DELETE]]></_method></order>`, 200)},
		{"malformed path escape", h19Ex("alice", "GET", "https://api.example.test/orders/%zz?_method=DELETE", "", 200)},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{tc.ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel || !entries[0].Loud {
			t.Errorf("%s: %+v, want loud mutating tunnel", tc.name, entries)
		}
	}
	// Underscore header spelling (CGI-style conversion).
	ex := h19Ex("alice", "GET", "https://api.example.test/orders/42", "", 200)
	ex.RequestHeaders = []models.HeaderRecord{{Name: "x_http_method_override", Present: true}}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
		entries[0].Verdict != VerdictHeaderOnSafe || !entries[0].Loud {
		t.Errorf("underscore header: %+v, want loud header-on-safe", entries)
	}
	// OPTIONS is a safe verb: an override header on it is
	// the same bypass shape as on GET/HEAD.
	ex = h19Ex("alice", "OPTIONS", "https://api.example.test/orders/42", "", 200)
	ex.RequestHeaders = []models.HeaderRecord{{Name: "x-http-method-override", Present: true}}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
		entries[0].Verdict != VerdictHeaderOnSafe || !entries[0].Loud {
		t.Errorf("OPTIONS header: %+v, want loud header-on-safe", entries)
	}
}

// Same path on different hosts is different surface: hits
// must not merge across origins, while loopback and
// leading-zero-port spellings of one origin aggregate.
func TestH19OriginGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/orders/42?_method=DELETE", "", 200),
		h19Ex("bob", "GET", "https://other.example.test/orders/42?_method=DELETE", "", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host hits merged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://localhost/orders/42?_method=DELETE", "", 200),
		h19Ex("alice", "GET", "https://127.0.0.1/orders/42?_method=DELETE", "", 200),
		h19Ex("alice", "GET", "https://api.example.test:0443/orders/42?_method=DELETE", "", 200),
		h19Ex("alice", "GET", "https://api.example.test/orders/42?_method=DELETE", "", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("origin spellings split: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 2 {
			t.Fatalf("origin spelling hits = %+v", entries)
		}
	}
}

// A hand-built Entry must not leak through Detail.
func TestH19DetailScrubsHandBuilt(t *testing.T) {
	e := Entry{
		Template: "/api/{sk-live-1234567890abcdef}\u202e", Method: "Bearer sk-live-1234567890abcdef",
		Verdict: VerdictMutatingTunnel, Loud: true,
		Identities: []string{"ghp_1234567890abcdefghij", "alice@example.test"},
		Hits:       1, Statuses: []int{200},
		Carriers: []string{"_method"}, Targets: []string{"DELETE"},
	}
	d := e.Detail()
	for _, leak := range []string{"sk-live-", "ghp_", "alice@example.test", "\u202e"} {
		if strings.Contains(d, leak) {
			t.Fatalf("Detail leaked %q: %s", leak, d)
		}
	}
}
