package debugpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AK second pass (2026-12-28b): a special scheme without
// its slashes, excess slashes and leading C0 controls resolve
// to the same host in a browser (sensitivefile already folds
// these), so they must not dodge the inventory or split
// pooling. Non-http(s) schemes stay ignored.
func TestReview20261228bSpecialSchemeSpellings(t *testing.T) {
	for _, u := range []string{
		"https:lab.test/actuator",
		"https:/lab.test/actuator",
		"https:////lab.test/actuator",
		"\x01https://lab.test/actuator",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(entries) != 1 || entries[0].Kind != KindActuator || entries[0].Verdict != VerdictServed ||
			entries[0].Endpoint != "https://lab.test/actuator" {
			t.Errorf("%q: %+v, want one served actuator at https://lab.test/actuator", u, entries)
		}
	}
	for _, u := range []string{
		"ftp:lab.test/actuator",
		"https:actuator",
		"https://lab.test/users",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(got) != 0 {
			t.Errorf("control %q: %+v, want none", u, got)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/actuator", 403),
		ex("bob", "GET", "https:lab.test/actuator", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].Verdict != VerdictServed {
		t.Errorf("pooling: %+v, want one 2-hit served entry", entries)
	}
}

// Alias matching must accept real separator spellings
// (api_docs, heap_dump, open_api, __debug__, swagger_ui) but
// not any string whose separators merely delete to a kind:
// a-c-t-u-a-t-o-r, actuator-, -env and api--docs are not
// routes any framework serves as the debug surface.
func TestReview20261228bAliasPrecision(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/api_docs", KindAPIDocs},
		{"/apiDocs", KindAPIDocs},
		{"/server_status", KindServerStatus},
		{"/heap_dump", KindHeapdump},
		{"/php_info", KindPHPInfo},
		{"/open_api", KindOpenAPI},
		{"/thread_dump", KindThreaddump},
		{"/graph_iql", KindGraphiQL},
		{"/__debug__", KindDebug},
		{"/_actuator", KindActuator},
		{"/swagger_ui", KindSwagger},
		{"/swagger-ui", KindSwagger},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind {
			t.Errorf("%s: %+v, want one %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{
		"/a-c-t-u-a-t-o-r", "/actuator-", "/-actuator", "/env-",
		"/-env", "/api--docs", "/h_eapdump", "/e_n_v",
		"/s-w-a-g-g-e-r", "/server--status", "/api_docs_",
		"/api_docs2", "/__debugger__",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %s: %+v, want none", path, got)
		}
	}
}

// Value-bearing segments and hand-built non-http(s) schemes
// must never print: an assignment under an innocuous name
// (x=<value>), an Authorization scheme plus value, and a
// javascript:/data: endpoint in a hand-built Entry are all
// credential-shaped free text. Ordinary routes and a
// host:port authority survive.
func TestReview20261228bValueSegmentAndSchemeLeak(t *testing.T) {
	fake := "SHORT" + "FAKE" + "VALUE"
	for _, seg := range []string{"x=" + fake, "Bearer%20" + fake, "Basic%20" + fake} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/"+seg+"/actuator", 200)})
		if len(entries) != 1 {
			t.Fatalf("%q: %+v, want one entry", seg, entries)
		}
		if blob := entries[0].Endpoint + "|" + entries[0].Detail(); strings.Contains(strings.ToLower(blob), strings.ToLower(fake)) {
			t.Errorf("value segment leaked: %s", blob)
		}
	}
	for _, endpoint := range []string{
		"javascript:" + fake + "/actuator",
		"data:text/plain," + fake + "/actuator",
		"https://lab.test/x=" + fake + "/actuator",
	} {
		e := Entry{Method: "GET", Endpoint: endpoint, Verdict: VerdictServed,
			Kind: KindActuator, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
		if d := e.Detail(); strings.Contains(d, fake) {
			t.Errorf("hand-built detail leaked: %s", d)
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/risk-management/actuator/health", 200)})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "/risk-management/actuator/health") {
		t.Errorf("control: %+v, want ordinary route preserved", entries)
	}
	e := Entry{Method: "GET", Endpoint: "lab.test:8443/actuator", Verdict: VerdictServed,
		Kind: KindActuator, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); !strings.Contains(d, "lab.test:8443/actuator") {
		t.Errorf("control detail: %s, want host:port preserved", d)
	}
}

// Variation-selector supplement marks are invisible and long
// s (ſ) case-folds to s, so neither may disguise a debug
// segment; near-misses stay quiet.
func TestReview20261228bVariationSelectorSupplementAndLongS(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/actuator\U000e0100", KindActuator},
		{"/metric\u017f", KindMetrics},
		{"/diagnostic\u017f", KindDiagnostics},
		{"/\u017ferver-status", KindServerStatus},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Verdict != VerdictServed {
			t.Errorf("%q: %+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{"/metric\u017f-guide", "/\u017ferver-statusx", "/actuatorx\U000e0100"} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %q: %+v, want none", path, got)
		}
	}
}
