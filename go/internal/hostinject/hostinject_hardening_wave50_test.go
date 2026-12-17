package hostinject

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 50, 2026-12-17. Adversarial spellings of
// one endpoint/identity/method must aggregate, lookalikes
// must stay quiet, and no supplied value may print.

func wave50Only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestWave50HostSpellingGroupingAndPorts(t *testing.T) {
	// Default port is scheme-relative: https:443 and
	// https:0443 are https, but https:80 is another
	// service and must not merge (likewise http:443).
	e := wave50Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test:443/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test:0443/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test.:443/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 4 || e.Endpoint != "https://app.example.test/reset" {
		t.Fatalf("default-port spellings split: %+v", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test:80/reset?host=evil.example.test", 200),
		ex("alice", "GET", "http://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "http://app.example.test:443/reset?host=evil.example.test", 200),
	})
	if len(entries) != 4 {
		t.Fatalf("non-default ports merged across services: %+v", entries)
	}
	// Trailing dot before a non-default port, an empty
	// port colon and repeated trailing dots are one host.
	// The :8443 pair and the bare-host trio are two
	// services.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test:8443/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test.:08443/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test:/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test../reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	})
	if len(entries) != 2 || entries[0].Hits+entries[1].Hits != 5 {
		t.Fatalf("trailing-dot/empty-port spellings split: %+v", entries)
	}
	// inet_aton and IPv6 spellings of one address group;
	// localhost is a different Host value from 127.0.0.1
	// and stays a separate entry.
	e = wave50Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://127.0.0.1/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://127.1/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://2130706433/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://0x7f000001/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://0177.0.0.1./reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://[::ffff:127.0.0.1]/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 6 || e.Endpoint != "https://127.0.0.1/reset" {
		t.Fatalf("loopback spellings split: %+v", e)
	}
	e = wave50Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://[::1]/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://[0:0:0:0:0:0:0:1]:443/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 2 || e.Endpoint != "https://[::1]/reset" {
		t.Fatalf("IPv6 spellings split: %+v", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://localhost/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://127.0.0.1/reset?host=evil.example.test", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("localhost merged with 127.0.0.1: %+v", entries)
	}
	// Fullwidth / ideographic-dot host spellings are the
	// same host to a browser (UTS46 mapping).
	e = wave50Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://ａｐｐ.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app。example。test/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 3 || e.Endpoint != "https://app.example.test/reset" {
		t.Fatalf("fullwidth host split: %+v", e)
	}
}

func TestWave50IdentityAndMethodPadding(t *testing.T) {
	// Padded / control-bearing spellings of one identity
	// aggregate and cannot inject a Detail line.
	e := wave50Only(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("\talice\n", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice\n# forged", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice\u200b", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("\ufeffalice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice\u2028forged", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) || e.Hits != 6 {
		t.Fatalf("identity spellings split: %+v", e)
	}
	if strings.ContainsAny(e.Detail(), "\n\r") || strings.Contains(e.Detail(), "forged") {
		t.Fatalf("identity injected into Detail: %q", e.Detail())
	}
	// Method padding/case/fullwidth aggregate; a digit
	// makes a different method, not a padded spelling.
	e = wave50Only(t, Analyze([]models.Exchange{
		ex("alice", " get ", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "ＧＥＴ", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET\n# forged", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 4 || e.Method != "GET" {
		t.Fatalf("method spellings split: %+v", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET2", "https://app.example.test/reset?host=evil.example.test", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("GET2 merged into GET: %+v", entries)
	}
}

func TestWave50URLObfuscationAndMalformedParts(t *testing.T) {
	// Browsers strip tab/newline bytes anywhere in a URL
	// and treat backslashes as slashes in the authority;
	// a percent-encoded host decodes before resolution.
	for _, rawURL := range []string{
		"ht\ttps://app.example.test/reset?host=evil.example.test",
		"https://app.example.test/re\nset?host=evil.example.test",
		"  https://app.example.test/reset?host=evil.example.test  ",
		`https:\\app.example.test/reset?host=evil.example.test`,
		`https:\/app.example.test/reset?host=evil.example.test`,
		"https:/app.example.test/reset?host=evil.example.test",
		"https:app.example.test/reset?host=evil.example.test",
		"https://app%2eexample%2etest/reset?host=evil.example.test",
		"https://%61pp.example.test/reset?host=evil.example.test",
	} {
		e := wave50Only(t, Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200)}))
		if e.Verdict != VerdictHostParamServed ||
			e.Endpoint != "https://app.example.test/reset" {
			t.Fatalf("obfuscated URL %q entry = %+v", rawURL, e)
		}
	}
	// One malformed pair must not discard the rest of the
	// query, and a stray percent in the path must not
	// discard the whole exchange.
	for _, rawURL := range []string{
		"https://app.example.test/reset?host=evil.example.test&x=%zz",
		"https://app.example.test/reset?x=%zz&host=evil.example.test",
		"https://app.example.test/reset%zz?host=evil.example.test",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostParamServed {
			t.Fatalf("malformed-part URL %q entries = %+v", rawURL, entries)
		}
	}
	// Scheme-relative userinfo renders as //host, never
	// the nonsense "://host".
	e := wave50Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "//user:pass@app.example.test/reset", 200),
	}))
	if e.Endpoint != "//app.example.test/reset" {
		t.Fatalf("scheme-relative endpoint = %q", e.Endpoint)
	}
}

func TestWave50ParamLookalikesAndObfuscatedNames(t *testing.T) {
	// Obfuscated spellings of a host parameter count:
	// fullwidth, zero-width, BOM-prefixed JSON keys, a
	// BOM before the JSON body, and header-name variants.
	for _, rawURL := range []string{
		"https://app.example.test/reset?ｈｏｓｔ=evil.example.test",
		"https://app.example.test/reset?ho%E2%80%8Bst=evil.example.test",
		"https://app.example.test/reset?host%5B%5D=evil.example.test",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200)})
		if len(entries) != 1 {
			t.Fatalf("obfuscated param %q missed: %+v", rawURL, entries)
		}
	}
	for _, body := range []string{
		"\ufeff{\"host\":\"evil.example.test\"}",
		`{"ｈｏｓｔ":"evil.example.test"}`,
		`{"host":"evil.example.test"}`,
		"a=%zz&host=evil.example.test",
	} {
		entries := Analyze([]models.Exchange{
			exBody("alice", "POST", "https://app.example.test/reset", 200, body),
		})
		if len(entries) != 1 {
			t.Fatalf("obfuscated body %q missed: %+v", body, entries)
		}
	}
	mk := func(headers []models.HeaderRecord) models.Exchange {
		e := ex("alice", "GET", "https://app.example.test/reset", 200)
		e.RequestHeaders = headers
		return e
	}
	for _, name := range []string{
		"X_Forwarded_Host", "X-Forwarded-Host:", "X-Forwarded-Server",
		"X-HTTP-Host-Override",
	} {
		entries := Analyze([]models.Exchange{mk([]models.HeaderRecord{
			{Name: name, Present: true},
		})})
		if len(entries) != 1 {
			t.Fatalf("header variant %q missed: %+v", name, entries)
		}
	}
	// Duplicate spellings of one header in one exchange
	// are one hit.
	e := wave50Only(t, Analyze([]models.Exchange{mk([]models.HeaderRecord{
		{Name: "X-Forwarded-Host", Present: true},
		{Name: "x_forwarded_host", Present: true},
		{Name: "X-Forwarded-Host", Present: false},
	})}))
	if e.Hits != 1 {
		t.Fatalf("duplicate header spellings double-counted: %+v", e)
	}
	// Lookalikes stay quiet: near-miss names, a Cyrillic
	// homoglyph, double-encoding (one decode is the
	// standard; the server sees "%68ost", not "host"), a
	// fragment-only parameter, and empty-ish values.
	quiet := []models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?hosts=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?hostile=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?myhost=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?base_url2=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?x-forwarded-hostname=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?h%D0%BEst=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?%2568ost=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset#?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?next=host", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=%20%09", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=%C2%A0", 200),
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"note":"host=evil.example.test"}`),
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"hosts":"evil.example.test"}`),
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"host":true}`),
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"host":null}`),
		mk([]models.HeaderRecord{{Name: "X-Forwarded-Hostname", Present: true}}),
		mk([]models.HeaderRecord{{Name: "Host", Present: true, Value: "evil.example.test"}}),
	}
	if entries := Analyze(quiet); len(entries) != 0 {
		t.Fatalf("lookalikes flagged: %+v", entries)
	}
}

func TestWave50SecretsDeterminismAndHugeInputs(t *testing.T) {
	// A token-shaped subdomain is a secret riding in the
	// host; it must not print in the endpoint or Detail.
	const tokenLabel = "aB3dF6hJ9kL2mN5pQ8rS1tV4wX7yZ0cE"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://"+tokenLabel+".app.example.test/reset?host=evil-98765.example.test", 200),
		ex("alice", "GET", "https://user-98765:pass-98765@app.example.test/reset/"+tokenLabel, 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		blob := strings.ToLower(fmt.Sprintf("%+v %s", e, e.Detail()))
		for _, secret := range []string{strings.ToLower(tokenLabel), "evil-98765", "user-98765", "pass-98765"} {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leaked in %s", secret, blob)
			}
		}
	}
	// Determinism under input reordering.
	in := []models.Exchange{
		ex("bob", "GET", "https://b.example.test/reset?host=evil.example.test", 403),
		ex("alice", "POST", "https://a.example.test/reset?domain=evil.example.test", 200),
		ex("alice", "GET", "https://user:pass@a.example.test/confirm", 200),
		ex("bob", "GET", "https://a.example.test/reset?host=evil.example.test", 200),
	}
	reversed := make([]models.Exchange, len(in))
	for i, e := range in {
		reversed[len(in)-1-i] = e
	}
	if !reflect.DeepEqual(Analyze(in), Analyze(reversed)) {
		t.Fatalf("reordering changed output:\n%+v\n%+v", Analyze(in), Analyze(reversed))
	}
	// Empty, malformed and huge inputs: no panic, no
	// unbounded identity in Detail, sane verdicts only.
	huge := []models.Exchange{
		ex("", "", "", 0),
		ex("alice", "GET", "://not a url?host=evil.example.test", 200),
		ex(strings.Repeat("a", 100000), "GET",
			"https://app.example.test/reset?host=evil.example.test", 200),
		exBody("alice", "POST", "https://app.example.test/reset", 200,
			`{"host":"`+strings.Repeat("x", 100000)+`"}`),
		ex("alice", "GET", "https://app.example.test/"+strings.Repeat("seg/", 5000)+
			"reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", -1),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 99999),
	}
	for i := 0; i < 2000; i++ {
		huge = append(huge, ex("alice", "GET",
			"https://app.example.test/reset?host=evil.example.test", 200))
	}
	got := Analyze(huge)
	for _, e := range got {
		if len(e.Detail()) > 20000 {
			t.Fatalf("Detail unbounded (%d chars) for %+v", len(e.Detail()), e.Method)
		}
		for _, id := range e.Identities {
			if len(id) > 128 {
				t.Fatalf("identity unbounded (%d chars)", len(id))
			}
		}
	}
}
