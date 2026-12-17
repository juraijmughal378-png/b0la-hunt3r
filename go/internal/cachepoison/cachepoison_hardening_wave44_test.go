package cachepoison

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 44: padding/injection, loopback+percent host
// spellings, contradictory Cache-Control, X-Cache tokens,
// quoted Vary.

func TestWave44IdentityMethodPaddingAggregation(t *testing.T) {
	var exchanges []models.Exchange
	for _, tc := range []struct{ identity, method string }{
		{" alice ", "G ET"}, {"alice\nFAKE", "get"},
		{"alice\u200b", " GET\t"}, {"", "GET"},
	} {
		exchanges = append(exchanges, hardeningEx(tc.identity, tc.method,
			"https://app.example.test/home", 200, hardeningUnkeyed, hardeningPublic, ""))
	}
	e := only(t, Analyze(exchanges), VerdictUnkeyedCacheable)
	if e.Hits != 4 || e.Method != "GET" ||
		!reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("entry = %+v, want 4 hits GET [alice]", e)
	}
	if strings.Contains(e.Detail(), "\n") || strings.Contains(e.Detail(), "FAKE") {
		t.Fatalf("detail injection: %q", e.Detail())
	}
}

func TestWave44TemplateControlAndPrivatePercent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET",
			"https://app.example.test/%61ccount/%0aFAKE", 200,
			nil, hardeningPublic, ""),
	})
	e := only(t, entries, VerdictCacheablePrivate)
	if strings.ContainsAny(e.Template, "\n\r\x00") {
		t.Fatalf("template carries control chars: %q", e.Template)
	}
}

func TestWave44ForeignHostLoopbackAndPercentSpellings(t *testing.T) {
	body := `<a href="//localhost/x">a</a><a href="//127.1/y">b</a>` +
		`<a href="//[::1]/z">c</a><a href="//2130706433/w">d</a>` +
		`<a href="https://127.0.0.1./v">e</a><a href="//0177.0.0.1/u">f</a>`
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "http://127.0.0.1:8080/home", 200,
			nil, hardeningPublic, body),
		hardeningEx("alice", "GET", "http://localhost/home", 200,
			nil, hardeningPublic, `<a href="//127.0.0.1/x">a</a>`),
		hardeningEx("alice", "GET", "https://app.example.test/home", 200,
			nil, hardeningPublic, `<a href="//%61pp.example.test/x">a</a>`),
		hardeningEx("alice", "GET", "https://my_host.example.test/home", 200,
			nil, hardeningPublic, `<a href="//my_host.example.test/x">a</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("same-host spellings flagged foreign: %+v", entries)
	}
	// Percent-encoded foreign host still counts, unnamed.
	entries = Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://app.example.test/home", 200,
			nil, hardeningPublic, `<a href="//%65vil.example.test/x">a</a>`),
	})
	e := only(t, entries, VerdictForeignHost)
	if e.ForeignHosts != 1 || strings.Contains(e.Detail(), "evil") {
		t.Fatalf("percent foreign host: %+v detail %q", e, e.Detail())
	}
}

func TestWave44CacheControlContradictionsAndXCacheTokens(t *testing.T) {
	notCacheable := []string{
		"private, public", "public, private",
		"max-age=0, max-age=60", "s-maxage=0, s-maxage=60",
		"max-age=60, max-age=0",
	}
	for _, cc := range notCacheable {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200,
				hardeningUnkeyed, []models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		only(t, entries, VerdictUnkeyedPresent)
	}
	// Field-scoped private/no-cache does not block shared
	// storage of the rest of the response.
	for _, cc := range []string{
		`private="Set-Cookie", max-age=60`,
		`no-cache="Set-Cookie", public`,
		"max-age=60, max-age=30",
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200,
				hardeningUnkeyed, []models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		only(t, entries, VerdictUnkeyedCacheable)
	}
	// X-Cache HIT is a token, not a substring.
	for _, xc := range []string{"HITACHI", "WHIT", "MISS"} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200,
				hardeningUnkeyed, []models.HeaderRecord{hdr("x-cache", xc)}, ""),
		})
		only(t, entries, VerdictUnkeyedPresent)
	}
	for _, xc := range []string{"HIT", "Hit from cloudfront", "TCP_HIT", "MISS, HIT"} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200,
				hardeningUnkeyed, []models.HeaderRecord{hdr("x-cache", xc)}, ""),
		})
		only(t, entries, VerdictUnkeyedCacheable)
	}
}

func TestWave44VaryQuotedDeterminismSecrets(t *testing.T) {
	exchanges := []models.Exchange{
		hardeningEx("bob", "GET", "https://app.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "public"),
				hdr("vary", `"X-Forwarded-Host"`)}, ""),
		hardeningEx("alice", "GET", "https://app.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "public"),
				hdr("vary", "\tx-forwarded-host\t")}, ""),
	}
	entries := Analyze(exchanges)
	only(t, entries, VerdictUnkeyedPresent)
	reversed := []models.Exchange{exchanges[1], exchanges[0]}
	if !reflect.DeepEqual(entries, Analyze(reversed)) {
		t.Fatalf("not deterministic: %+v vs %+v", entries, Analyze(reversed))
	}
}
