package corspreflight

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.
// Note: Access-Control-Allow-Origin/-Credentials verdicts
// belong to headerpolicy by design; this package must
// neither judge nor leak header values.

func TestHardeningIdentityNormalisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", "OPTIONS", "http://lab/api/items", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/api/items", 204, "", ""),
		ex("", "OPTIONS", "http://lab/api/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed {
		t.Fatalf("verdict = %s, want single-identity served (identities %q)", e.Verdict, e.Identities)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
}

func TestHardeningMethodSanitisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET\n# forged", "http://lab/api/echo?origin="+testOrigin, 200, "", "seen "+testOrigin),
		ex("alice", " options ", "http://lab/api/items", 204, "", ""),
		ex("alice", "\tOPTIONS", "http://lab/api/items", 204, "", ""),
	})
	for _, e := range entries {
		if strings.ContainsAny(e.Method, "\n\r#") || strings.Contains(e.Detail(), "\n") {
			t.Fatalf("method injection survived: method=%q detail=%q", e.Method, e.Detail())
		}
	}
	// Whitespace spellings of OPTIONS are still OPTIONS.
	found := false
	for _, e := range entries {
		if e.Endpoint == "http://lab/api/items" && e.Verdict == VerdictPreflightServed && e.Hits == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("whitespace OPTIONS spellings not grouped: %+v", entries)
	}
	// A blank method must not mint a reflected entry.
	entries = Analyze([]models.Exchange{
		ex("alice", "", "http://lab/api/echo?origin="+testOrigin, 200, "", "seen "+testOrigin),
	})
	if len(entries) != 0 {
		t.Fatalf("blank-method entry minted: %+v", entries)
	}
}

func TestHardeningHostSpellingGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://api.example.test/api/items", 204, "", ""),
		ex("bob", "OPTIONS", "https://api.example.test:443/api/items", 204, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test./api/items", 204, "", ""),
	}))
	if e.Endpoint != "https://api.example.test/api/items" || e.Hits != 3 ||
		e.Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("host spellings split: %+v", e)
	}
}

func TestHardeningTemplateFoldsShortIDsAndMatrixParams(t *testing.T) {
	for _, seg := range []string{"abc123", "cust_42", "-123", "42.json", "u12345", "507f1f77bcf86cd799439011"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "OPTIONS", "http://lab/api/items/"+seg, 204, "", ""),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Fatalf("segment %q leaked verbatim in endpoint %q", seg, e.Endpoint)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items;jsessionid=zzz999secret", 204, "", ""),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("matrix parameter leaked in endpoint %q", e.Endpoint)
	}
}

func TestHardeningPathSpellingGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/API/ITEMS", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/api/./items", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/api/x/../items", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/%61pi/items", 204, "", ""),
	}))
	if e.Hits != 5 || e.Endpoint != "http://lab/api/items" {
		t.Fatalf("path spellings split grouping: %+v", e)
	}
}

func TestHardeningOriginParamVariants(t *testing.T) {
	cases := []struct{ name, url, body string }{
		{"semicolon query", "http://lab/api/echo?x=1;origin=" + testOrigin, ""},
		{"whitespace name", "http://lab/api/echo?%20origin%20=" + testOrigin, ""},
		{"origin_url", "http://lab/api/echo?origin_url=" + testOrigin, ""},
		{"cors_origin body", "http://lab/api/echo", `{"cors_origin":"` + testOrigin + `"}`},
		{"semicolon form", "http://lab/api/echo", "x=1;origin=https%3A%2F%2Fevil.example"},
		{"array json", "http://lab/api/echo", `{"origin":["` + testOrigin + `"]}`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", tc.url, 200, tc.body, "seen "+testOrigin),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
			t.Errorf("%s: entries = %+v, want origin_param_reflected", tc.name, entries)
		}
	}
}

func TestHardeningTrivialOriginValuesNotReflected(t *testing.T) {
	// A one-character or generic value appearing somewhere
	// in a body is not an origin reflection.
	for _, value := range []string{"a", "/", "true", "en", "200"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/echo?origin="+value, 200, "",
				`{"ok":true,"lang":"en","path":"/","code":200,"a":1}`),
		})
		if len(entries) != 0 {
			t.Errorf("origin=%q: trivial value counted as reflected: %+v", value, entries)
		}
	}
	// Substring of a longer unrelated host is not verbatim
	// reflection of the origin value.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/echo?origin=evil.example", 200, "",
			`{"host":"notevil.example.com"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("substring match counted as reflection: %+v", entries)
	}
}

func TestHardeningEscapedReflectionCounts(t *testing.T) {
	// JSON-escaped and HTML-escaped echoes are still the
	// origin value reflected to a client that parses them.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/echo?origin="+testOrigin, 200, "",
			`{"allowed":"https:\/\/evil.example"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Fatalf("JSON-escaped reflection missed: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/echo?origin=https://evil.example/?a=1%26b=2", 200, "",
			`<a href="https://evil.example/?a=1&amp;b=2">x</a>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Fatalf("HTML-escaped reflection missed: %+v", entries)
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "OPTIONS", Endpoint: "http://lab/api/items",
		Verdict: "bogus_verdict", Identities: []string{"alice"}, Hits: 1, Statuses: []int{204}}
	if strings.Contains(e.Detail(), "refused 4xx") {
		t.Fatalf("unknown verdict misreported as refused: %q", e.Detail())
	}
}

func TestHardeningHeadersNeitherJudgedNorLeaked(t *testing.T) {
	// Wildcard+credentials and reflected-Origin ACAO are
	// headerpolicy's verdicts. Here they must not mint an
	// origin_param_reflected entry, and no header value may
	// appear in Detail/Endpoint.
	const secret = "https://attacker.example.test"
	entries := Analyze([]models.Exchange{
		{
			IdentityLabel: "alice", Method: "OPTIONS",
			URL: "https://api.example.test/api/items", Status: 204,
			RequestHeaders: []models.HeaderRecord{
				{Name: " Origin ", Present: true, Value: secret},
				{Name: "Access-Control-Request-Method", Present: true, Value: "PUT"},
			},
			ResponseHeaders: []models.HeaderRecord{
				{Name: "access-control-allow-origin", Present: true, Value: secret},
				{Name: "Access-Control-Allow-Credentials", Present: true, Value: "true"},
			},
		},
		{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://api.example.test/api/items", Status: 200,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "Access-Control-Allow-Origin", Present: true, Value: "*"},
				{Name: "Access-Control-Allow-Credentials", Present: true, Value: "true"},
			},
			ResponseBody: "{}",
		},
	})
	for _, e := range entries {
		if e.Verdict == VerdictOriginParamReflected {
			t.Fatalf("header reflection judged here (headerpolicy's job): %+v", e)
		}
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("header value leaked: %q", e.Detail())
		}
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string // "" = no entry
	}{
		{199, ""}, {200, VerdictPreflightServed}, {204, VerdictPreflightServed},
		{299, VerdictPreflightServed}, {300, ""}, {301, ""}, {304, ""},
		{400, VerdictPreflightRefused}, {499, VerdictPreflightRefused},
		{500, ""}, {0, ""},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "OPTIONS", "http://lab/api/items", tc.status, "", ""),
		})
		if tc.want == "" {
			if len(entries) != 0 {
				t.Errorf("status %d: entries = %+v, want none", tc.status, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Errorf("status %d: entries = %+v, want %s", tc.status, entries, tc.want)
		}
	}
}

func TestHardeningCrossHostAndSchemeSeparate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://a.example.test/api/items", 204, "", ""),
		ex("bob", "OPTIONS", "https://b.example.test/api/items", 204, "", ""),
		ex("bob", "OPTIONS", "http://a.example.test/api/items", 204, "", ""),
	})
	if len(entries) != 3 {
		t.Fatalf("cross-host/scheme merged: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictPreflightServed {
			t.Fatalf("fabricated multi-identity across hosts: %+v", e)
		}
	}
}

func TestHardeningOriginValueInPathNotLeaked(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://user:s3cr3tpass@lab/echo/https%3A%2F%2Fevil.example", 204, "", ""),
	})
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "s3cr3tpass") || strings.Contains(e.Endpoint, "evil") ||
			strings.Contains(e.Detail(), "s3cr3tpass") {
			t.Fatalf("userinfo/origin leaked: %+v detail=%q", e, e.Detail())
		}
	}
}

func TestHardeningDeterminismImmutability(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "OPTIONS", "http://lab/api/items/2?origin="+testOrigin, 204, "", "seen "+testOrigin),
		ex("alice", "OPTIONS", "http://lab/api/items/1", 200, "", ""),
		ex("alice", "GET", "http://lab/api/echo?origin="+testOrigin, 200, "", "seen "+testOrigin),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated: %+v", input)
	}
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mutated"
		if again := Analyze(input); again[0].Identities[0] == "mutated" {
			t.Fatalf("returned slice aliases internal state")
		}
	}
}
