package hostinject

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.

func hardeningOnly(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestHardeningIdentityNormalisation(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
}

func TestHardeningMethodSanitisation(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET\n# forged", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if strings.ContainsAny(e.Method, "\n\r#") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("method injection survived: method=%q detail=%q", e.Method, e.Detail())
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "  ", "https://app.example.test/reset?host=evil.example.test", 200),
	}); len(entries) != 0 {
		t.Fatalf("blank-method entry minted: %+v", entries)
	}
	// Whitespace/case spellings of one method group.
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", " get ", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 2 || e.Method != "GET" {
		t.Fatalf("method grouping entry = %+v", e)
	}
}

func TestHardeningEndpointHostSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test:443/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test./reset?host=evil.example.test", 200),
	}))
	if e.Hits != 3 || e.Endpoint != "https://app.example.test/reset" {
		t.Fatalf("host spelling split entry = %+v", e)
	}
}

func TestHardeningTemplateFoldsShortAndObjectIDs(t *testing.T) {
	for _, seg := range []string{
		"abc123", "cust_42", "-123", "42.json", "u12345",
		"507f1f77bcf86cd799439011",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset/"+seg+"?host=evil.example.test", 200),
		}))
		if strings.Contains(e.Endpoint, seg) || !strings.Contains(e.Endpoint, "{id}") {
			t.Fatalf("segment %q leaked in endpoint %q", seg, e.Endpoint)
		}
	}
}

func TestHardeningMatrixParamNotLeaked(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset;jsessionid=zzz999secret?host=evil.example.test", 200),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("endpoint %q leaks matrix parameter", e.Endpoint)
	}
}

func TestHardeningPathSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/RESET?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/./reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/x/../reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/%72eset?host=evil.example.test", 200),
	}))
	if e.Hits != 5 {
		t.Fatalf("path spellings split grouping: %+v", e)
	}
}

func TestHardeningParamSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?Host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?HOST=evil.example.test", 200),
	}))
	if e.Hits != 3 {
		t.Fatalf("param spellings split grouping: %+v", e)
	}
	entries := Analyze([]models.Exchange{
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"base_url":"https://evil.example.test"}`),
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"baseUrl":"https://evil.example.test"}`),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("base_url/baseUrl split grouping: %+v", entries)
	}
}

func TestHardeningParamNameWhitespaceAndControl(t *testing.T) {
	for _, body := range []string{
		`{" host ":"evil.example.test"}`,
		"{\"host\\n# forged\":\"evil.example.test\"}",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://app.example.test/reset", 200, body),
		}))
		if strings.ContainsAny(e.Param, "\n\r#") || strings.Contains(e.Detail(), "\n") {
			t.Fatalf("param injection survived: param=%q detail=%q", e.Param, e.Detail())
		}
	}
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?%20host%20=evil.example.test", 200),
	}))
	if e.Verdict != VerdictHostParamServed {
		t.Fatalf("whitespace param name missed: %+v", e)
	}
}

func TestHardeningSemicolonSeparators(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?a=1;host=evil.example.test", 200),
	}))
	if e.Verdict != VerdictHostParamServed {
		t.Fatalf("semicolon query separator dropped signal: %+v", e)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://app.example.test/reset", 200, "a=1;host=evil.example.test"),
	}))
	if e.Verdict != VerdictHostParamServed {
		t.Fatalf("semicolon form separator dropped signal: %+v", e)
	}
}

func TestHardeningForwardedHostHeaders(t *testing.T) {
	// Exchange now records request headers (presence;
	// values only for allowlisted names). A forwarded-host
	// header is the classic client-supplied host shape and
	// must be inventoried; duplicate records of it in one
	// exchange are one hit, and its value never prints.
	const secret = "evil-header-host-98765.example.test"
	mk := func(headers []models.HeaderRecord) models.Exchange {
		e := ex("alice", "GET", "https://app.example.test/reset", 200)
		e.RequestHeaders = headers
		return e
	}
	e := hardeningOnly(t, Analyze([]models.Exchange{mk([]models.HeaderRecord{
		{Name: "Host", Present: true, Value: "app.example.test"},
		{Name: "X-Forwarded-Host", Present: true, Value: secret},
		{Name: "x-forwarded-host", Present: true, Value: secret},
		{Name: " X-Forwarded-Host ", Present: true, Value: secret},
	})}))
	if e.Hits != 1 || e.Verdict != VerdictHostParamServed {
		t.Fatalf("forwarded-host header entry = %+v", e)
	}
	if blob := fmt.Sprintf("%+v %s", e, e.Detail()); strings.Contains(blob, secret) {
		t.Fatalf("header value leaked: %s", blob)
	}
	for _, name := range []string{"X-Host", "Forwarded", "X-Original-Host"} {
		entries := Analyze([]models.Exchange{mk([]models.HeaderRecord{
			{Name: name, Present: true, Value: secret},
		})})
		if len(entries) != 1 {
			t.Fatalf("header %s not inventoried: %+v", name, entries)
		}
	}
	// Host alone is every request, not a signal; an absent
	// forwarded-host record is not presence.
	if entries := Analyze([]models.Exchange{mk([]models.HeaderRecord{
		{Name: "Host", Present: true, Value: "app.example.test"},
		{Name: "X-Forwarded-Host", Present: false},
	})}); len(entries) != 0 {
		t.Fatalf("host-only/absent entries = %+v", entries)
	}
}

func TestHardeningHostParamVariants(t *testing.T) {
	for _, name := range []string{
		"x-original-host", "forwarded-host", "original-host",
		"x_forwarded_host", "http-host", "server-name",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?"+name+"=evil.example.test", 200),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostParamServed {
			t.Fatalf("param %s missed: %+v", name, entries)
		}
	}
}

func TestHardeningUserinfoSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"//user:pass@app.example.test/reset",
		`https:\\user:pass@app.example.test/reset`,
		"https://user%40evil.example.test:pass@app.example.test/reset",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictUserinfoURLServed {
			t.Fatalf("userinfo spelling %q missed: %+v", rawURL, entries)
		}
		if strings.Contains(entries[0].Endpoint, "pass") || strings.Contains(entries[0].Endpoint, "user") {
			t.Fatalf("userinfo leaked in endpoint %q", entries[0].Endpoint)
		}
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	for status, want := range map[int]string{
		199: "", 200: VerdictHostParamServed, 299: VerdictHostParamServed,
		300: "", 304: "", 400: VerdictHostParamRefused,
		499: VerdictHostParamRefused, 500: "",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", status),
		})
		if want == "" {
			if len(entries) != 0 {
				t.Fatalf("status %d entries = %+v, want none", status, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Fatalf("status %d entries = %+v, want %s", status, entries, want)
		}
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "https://app.example.test/reset",
		Param: "host", Verdict: "bogus_verdict", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "refused 4xx") {
		t.Fatalf("unknown verdict misreported as refused: %s", e.Detail())
	}
}

func TestHardeningDeterminismImmutabilityCrossHost(t *testing.T) {
	in := []models.Exchange{
		ex("bob", "GET", "https://b.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://a.example.test/reset?host=evil.example.test", 200),
		exBody("alice", "POST", "https://a.example.test/reset", 403, `{"domain":"evil.example.test"}`),
	}
	snapshot := fmt.Sprintf("%+v", in)
	first := Analyze(in)
	if len(first) != 3 {
		t.Fatalf("cross-host entries merged: %+v", first)
	}
	for i := 0; i < 20; i++ {
		if got := Analyze(in); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	if fmt.Sprintf("%+v", in) != snapshot {
		t.Fatalf("input mutated")
	}
	first[0].Identities[0] = "mutated"
	if again := Analyze(in); again[0].Identities[0] == "mutated" {
		t.Fatalf("returned slices alias internal state")
	}
	// http and https on one host stay separate.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("http/https merged: %+v", entries)
	}
}
