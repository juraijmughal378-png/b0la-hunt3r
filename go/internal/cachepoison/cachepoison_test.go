package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hdr(name, value string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Present: true, Value: value}
}

func ex(method, url string, status int, req, resp []models.HeaderRecord, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice", Method: method, URL: url, Status: status,
		RequestHeaders: req, ResponseHeaders: resp, ResponseBody: body,
	}
}

func verdicts(entries []Entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Verdict
	}
	return out
}

func only(t *testing.T, entries []Entry, verdict string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Verdict == verdict {
			return e
		}
	}
	t.Fatalf("verdict %s not in %v", verdict, verdicts(entries))
	return Entry{}
}

func TestUnkeyedCacheableLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=300")}, "<html/>"),
	})
	e := only(t, entries, VerdictUnkeyedCacheable)
	if !e.Loud || e.Template != "/home" || e.Method != "GET" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if len(e.Headers) != 1 || e.Headers[0] != "x-forwarded-host" {
		t.Fatalf("headers = %v", e.Headers)
	}
	if !strings.Contains(e.Detail(), "x-forwarded-host") {
		t.Fatalf("detail = %q", e.Detail())
	}
}

func TestUnkeyedPresentQuietWhenNotCacheable(t *testing.T) {
	for _, cc := range []string{
		"private, max-age=300", "no-store", "no-cache, max-age=300",
		"max-age=0", "s-maxage=0, max-age=300", "public, no-store",
		"max-age=soon", "",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://shop.example.test/home", 200,
				[]models.HeaderRecord{hdr("x-original-url", "")},
				[]models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		e := only(t, entries, VerdictUnkeyedPresent)
		if e.Loud {
			t.Fatalf("cc %q: quiet verdict marked loud", cc)
		}
		for _, en := range entries {
			if en.Verdict == VerdictUnkeyedCacheable {
				t.Fatalf("cc %q: must suppress cacheable, got %v", cc, verdicts(entries))
			}
		}
	}
}

func TestCacheableDirectiveShapes(t *testing.T) {
	for _, cc := range []string{
		"public", "s-maxage=60", "max-age=60", "PUBLIC, Max-Age=60",
		`max-age="60"`, "immutable, max-age=31536000",
	} {
		entries := Analyze([]models.Exchange{
			ex("HEAD", "https://shop.example.test/home", 200,
				[]models.HeaderRecord{hdr("forwarded", "")},
				[]models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		e := only(t, entries, VerdictUnkeyedCacheable)
		if e.Method != "HEAD" {
			t.Fatalf("cc %q: method = %q", cc, e.Method)
		}
	}
}

func TestAgeAndXCacheEvidence(t *testing.T) {
	// Age: presence only is recorded, and presence is the
	// evidence — even alongside a forbidding directive, a
	// cache demonstrably stored and re-served it.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-host", "")},
			[]models.HeaderRecord{hdr("age", ""), hdr("cache-control", "no-store")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	// X-Cache with a HIT value (not recorded in practice)
	// counts; presence-only or MISS does not.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-host", "")},
			[]models.HeaderRecord{hdr("x-cache", "HIT from cache1")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	for _, resp := range [][]models.HeaderRecord{
		{hdr("x-cache", "")},
		{hdr("x-cache", "MISS from cache1")},
	} {
		entries = Analyze([]models.Exchange{
			ex("GET", "https://shop.example.test/home", 200,
				[]models.HeaderRecord{hdr("x-host", "")}, resp, ""),
		})
		only(t, entries, VerdictUnkeyedPresent)
	}
}

func TestVaryMitigation(t *testing.T) {
	// Full coverage downgrades loud to quiet.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("vary", "Accept-Encoding, X-Forwarded-Host"),
			}, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %v", verdicts(entries))
	}
	only(t, entries, VerdictUnkeyedPresent)

	// Vary: * covers everything.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{hdr("cache-control", "public"), hdr("vary", "*")}, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)

	// Partial coverage: the uncovered header stays loud,
	// the covered one is quiet inventory.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", ""), hdr("x-original-url", "")},
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("vary", "x-forwarded-host"),
			}, ""),
	})
	loud := only(t, entries, VerdictUnkeyedCacheable)
	if len(loud.Headers) != 1 || loud.Headers[0] != "x-original-url" {
		t.Fatalf("loud headers = %v", loud.Headers)
	}
	quiet := only(t, entries, VerdictUnkeyedPresent)
	if len(quiet.Headers) != 1 || quiet.Headers[0] != "x-forwarded-host" {
		t.Fatalf("quiet headers = %v", quiet.Headers)
	}

	// Vary naming other headers does not mitigate.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{hdr("cache-control", "public"), hdr("vary", "Accept-Encoding")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)
}

func TestForeignHostReflected(t *testing.T) {
	body := `<a href="https://shop.example.test/self">s</a>` +
		`<a href="https://evil.example.net/x">e</a>` +
		`<img src="http://cdn.other.test:8080/i.png">` +
		`<a href="https://user@evil.example.net/y">again</a>`
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")}, body),
	})
	e := only(t, entries, VerdictForeignHost)
	if !e.Loud || e.ForeignHosts != 2 {
		t.Fatalf("entry = %+v", e)
	}
	// Value-free: no host name anywhere in the entry.
	blob := e.Detail() + e.Template + strings.Join(e.Headers, ",")
	for _, secret := range []string{"evil", "cdn.other", "shop.example"} {
		if strings.Contains(blob, secret) {
			t.Fatalf("entry leaks %q: %q", secret, blob)
		}
	}
}

func TestForeignHostSameHostAndUncacheableNotFlagged(t *testing.T) {
	// Same host (case/port variants) is the normal shape.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil,
			[]models.HeaderRecord{hdr("cache-control", "public")},
			`<a href="https://SHOP.example.test:443/a">a</a><a href="/relative">r</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %v", verdicts(entries))
	}
	// Foreign host in a non-cacheable response: not stored,
	// not flagged.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil,
			[]models.HeaderRecord{hdr("cache-control", "private, no-store")},
			`<a href="https://evil.example.net/x">e</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %v", verdicts(entries))
	}
	// A recorded Location value (never in practice) is
	// scanned too.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil,
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("location", "https://evil.example.net/next"),
			}, ""),
	})
	only(t, entries, VerdictForeignHost)
}

func TestCacheablePrivateShape(t *testing.T) {
	for _, path := range []string{
		"/account", "/user/profile", "/admin/users", "/settings",
		"/billing/invoices", "/dashboard", "/me", "/account-settings",
		"/profile.html",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test"+path, 200, nil,
				[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")}, ""),
		})
		e := only(t, entries, VerdictCacheablePrivate)
		if e.Loud {
			t.Fatalf("%s: private shape must be quiet", path)
		}
	}
	// Lookalikes and public paths are not private shape;
	// private path without shared-cacheability is fine.
	for _, tc := range []struct{ path, cc string }{
		{"/theme", "public"}, {"/administrator", "public"},
		{"/products", "public"}, {"/account", "private, no-store"},
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test"+tc.path, 200, nil,
				[]models.HeaderRecord{hdr("cache-control", tc.cc)}, ""),
		})
		if len(entries) != 0 {
			t.Fatalf("%s cc=%s: entries = %v", tc.path, tc.cc, verdicts(entries))
		}
	}
}

func TestSkipsAndNilHeaders(t *testing.T) {
	unkeyed := []models.HeaderRecord{hdr("x-forwarded-host", "")}
	pub := []models.HeaderRecord{hdr("cache-control", "public")}
	cases := []models.Exchange{
		ex("POST", "https://a.example.test/home", 200, unkeyed, pub, ""), // not stored method
		ex("PUT", "https://a.example.test/home", 200, unkeyed, pub, ""),  // ditto
		ex("GET", "https://a.example.test/home", 403, unkeyed, pub, ""),  // refused
		ex("GET", "https://a.example.test/home", 302, unkeyed, pub, ""),  // redirect not 2xx
		ex("GET", "https://a.example.test/home", 500, unkeyed, pub, ""),  // error
		ex("GET", "://bad url", 200, unkeyed, pub, ""),                   // unparseable
		ex("GET", "/relative/path", 200, unkeyed, pub, ""),               // no host
		ex("GET", "https://a.example.test/home", 200, nil, nil, ""),      // nothing captured
		ex("GET", "https://a.example.test/home", 200, nil, pub, ""),      // no unkeyed known
		ex("GET", "https://a.example.test/products", 200, nil, pub, ""),  // cacheable public page
	}
	if entries := Analyze(cases); len(entries) != 0 {
		t.Fatalf("entries = %v", verdicts(entries))
	}
	// Unkeyed known, response headers not captured:
	// cacheability unknown, so quiet only.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://a.example.test/home", 200, unkeyed, nil, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)
	if len(Analyze(nil)) != 0 {
		t.Fatal("empty input must yield no entries")
	}
}

func TestAggregationAndSorting(t *testing.T) {
	mk := func(identity, method, path string, status int, reqName string) models.Exchange {
		e := ex(method, "https://a.example.test"+path, status,
			[]models.HeaderRecord{hdr(reqName, "")},
			[]models.HeaderRecord{hdr("cache-control", "public")}, "")
		e.IdentityLabel = identity
		return e
	}
	entries := Analyze([]models.Exchange{
		mk("bob", "GET", "/items/42", 200, "x-forwarded-proto"),
		mk("alice", "GET", "/items/7", 201, "x-forwarded-host"),
		mk("alice", "HEAD", "/items/7", 200, "x-forwarded-host"),
		// Quiet entry on an alphabetically earlier template:
		// loud still sorts first.
		ex("GET", "https://a.example.test/aaa", 200,
			[]models.HeaderRecord{hdr("x-host", "")},
			[]models.HeaderRecord{hdr("cache-control", "private")}, ""),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud || !entries[1].Loud || entries[2].Loud {
		t.Fatalf("loud-first sort broken: %+v", entries)
	}
	// Same template: GET before HEAD.
	if entries[0].Method != "GET" || entries[1].Method != "HEAD" {
		t.Fatalf("method tiebreak: %+v", entries)
	}
	agg := entries[0]
	if agg.Template != "/items/{id}" || agg.Hits != 2 {
		t.Fatalf("agg = %+v", agg)
	}
	if strings.Join(agg.Identities, ",") != "alice,bob" {
		t.Fatalf("identities = %v", agg.Identities)
	}
	if len(agg.Statuses) != 2 || agg.Statuses[0] != 200 || agg.Statuses[1] != 201 {
		t.Fatalf("statuses = %v", agg.Statuses)
	}
	if strings.Join(agg.Headers, ",") != "x-forwarded-host,x-forwarded-proto" {
		t.Fatalf("headers = %v", agg.Headers)
	}
}

func TestDetailAllVerdicts(t *testing.T) {
	base := Entry{Template: "/x", Method: "GET", Headers: []string{"x-host"},
		ForeignHosts: 3, Identities: []string{"alice"}, Hits: 2, Statuses: []int{200}}
	for verdict, want := range map[string]string{
		VerdictUnkeyedCacheable: "shared-cacheable",
		VerdictForeignHost:      "3 distinct foreign host",
		VerdictUnkeyedPresent:   "not shown shared-cacheable",
		VerdictCacheablePrivate: "private-looking",
		"unknown_verdict":       "2 hit(s)",
	} {
		e := base
		e.Verdict = verdict
		if !strings.Contains(e.Detail(), want) {
			t.Fatalf("%s detail = %q, want %q", verdict, e.Detail(), want)
		}
	}
}

func TestAllUnkeyedHeaderNames(t *testing.T) {
	var req []models.HeaderRecord
	for _, name := range []string{
		"X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto",
		"X-Original-URL", "X-Rewrite-URL", "X-Host", "Forwarded",
		"X-Forwarded-For",
	} {
		req = append(req, hdr(name, ""))
	}
	entries := Analyze([]models.Exchange{
		ex("GET", "https://a.example.test/home", 200, req,
			[]models.HeaderRecord{hdr("cache-control", "private")}, ""),
	})
	e := only(t, entries, VerdictUnkeyedPresent)
	if len(e.Headers) != 8 {
		t.Fatalf("headers = %v", e.Headers)
	}
}
