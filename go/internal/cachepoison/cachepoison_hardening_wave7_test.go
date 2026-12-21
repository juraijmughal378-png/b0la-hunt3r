package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var wave7Public = []models.HeaderRecord{hdr("cache-control", "public, max-age=300")}
var wave7Unkeyed = []models.HeaderRecord{hdr("x-forwarded-host", "")}

// Wave7 R: shared HTTP caches store http(s) only —
// ftp/ws/scheme-relative spellings are not inventoried,
// while an upper-case HTTPS scheme still is.
func TestWave7SchemeGate(t *testing.T) {
	for _, url := range []string{
		"ftp://app.example.test/account",
		"ws://app.example.test/account",
		"//app.example.test/account",
		"file:///account",
	} {
		if got := Analyze([]models.Exchange{
			ex("GET", url, 200, wave7Unkeyed, wave7Public, ""),
		}); len(got) != 0 {
			t.Fatalf("%s inventoried: %+v", url, got)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("GET", "HTTPS://app.example.test/account", 200, wave7Unkeyed, wave7Public, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)
}

// Wave7 R: browser URL cleanup (tab/LF/CR removal,
// leading C0/space trim) applies before parsing, so a
// spliced spelling keys as the plain path instead of
// vanishing.
func TestWave7BrowserURLCleanup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/\taccount", 200, wave7Unkeyed, wave7Public, ""),
		ex("GET", "  https://app.example.test/acc\nount", 200, wave7Unkeyed, wave7Public, ""),
		ex("GET", "https://app.example.test/account", 200, wave7Unkeyed, wave7Public, ""),
	})
	e := only(t, entries, VerdictUnkeyedCacheable)
	if e.Template != "/account" || e.Hits != 3 {
		t.Fatalf("cleaned spellings split/vanished: %+v", e)
	}
}

// Wave7 R: a decoded ?/#/%/space in a segment is
// re-escaped in the template, never forging a query,
// fragment or extra segment.
func TestWave7TemplateEscaping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/foo%3Fbar%23baz/account", 200, nil, wave7Public, ""),
		ex("GET", "https://app.example.test/foo%20bar/account", 200, nil, wave7Public, ""),
	})
	for _, e := range entries {
		if strings.ContainsAny(e.Template, "?# ") {
			t.Fatalf("template forged shape: %q", e.Template)
		}
	}
	e := only(t, entries, VerdictCacheablePrivate)
	if e.Template != "/foo%3Fbar%23baz/account" && e.Template != "/foo%20bar/account" {
		t.Fatalf("unexpected template %q", e.Template)
	}
}

// Wave7 R: IPv4-mapped IPv6 hosts in a served body are
// judged as the IPv4 host they map — a mapped foreign
// host counts, a mapped loopback on a loopback request
// does not, and an IPv6 zone is not a different host.
func TestWave7MappedIPv6ForeignHosts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/page", 200, nil, wave7Public,
			`<a href="https://[::ffff:203.0.113.9]/x">x</a>`),
	})
	e := only(t, entries, VerdictForeignHost)
	if e.ForeignHosts != 1 || strings.Contains(e.Detail(), "203.0.113") {
		t.Fatalf("mapped foreign host missed/leaked: %+v %q", e, e.Detail())
	}
	for _, tc := range []struct{ url, body string }{
		{"https://127.0.0.1/page", `<a href="https://[::ffff:127.0.0.1]/x">x</a>`},
		{"https://[::ffff:127.0.0.1]/page", `<a href="https://127.0.0.1/x">x</a>`},
		{"https://[fe80::1%25eth0]/page", `<a href="https://[fe80::1]/x">x</a>`},
	} {
		for _, entry := range Analyze([]models.Exchange{
			ex("GET", tc.url, 200, nil, wave7Public, tc.body),
		}) {
			if entry.Verdict == VerdictForeignHost {
				t.Fatalf("%s body %s judged foreign: %+v", tc.url, tc.body, entry)
			}
		}
	}
}
