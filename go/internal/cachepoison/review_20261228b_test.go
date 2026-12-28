package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: numeric tab/newline
// character references and \u0009 escapes decode in an
// attribute/JSON string and are then removed by URL
// parsing, so the reflected host still navigates; the
// named &commat; entity likewise turns the own host
// into userinfo. Conversely &period; spelling the own
// host must not count as foreign.
func TestReview20261228bEntityTabAndNamed(t *testing.T) {
	public := []models.HeaderRecord{hdr("cache-control", "public, max-age=300")}
	for _, body := range []string{
		`<a href="https://&#9;evil.example.test/x">x</a>`,
		`<a href="https://&#x0a;evil.example.test/x">x</a>`,
		`<a href="https://&#13;evil.example.test/x">x</a>`,
		`{"u":"https://\u0009evil.example.test/x"}`,
		`<a href="https://shop.example.test&commat;evil.example.test/x">x</a>`,
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://shop.example.test/home", 200, nil, public, body),
		})
		only(t, entries, VerdictForeignHost)
	}
	// Positive control: plain foreign host still fires,
	// and the own host spelled with &period; stays quiet.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil, public,
			`<a href="https://shop&period;example&period;test/x">x</a>`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictForeignHost {
			t.Fatalf("own host via &period; counted foreign: %+v", entries)
		}
	}
}

// Review 2026-12-28 second pass: a percent-encoded
// request host (browsers decode it before resolving)
// failed url.Parse and the whole exchange vanished.
func TestReview20261228bPercentEncodedHost(t *testing.T) {
	for _, rawURL := range []string{
		"https://shop%2eexample.test/account",
		"https://%73hop.example.test/account",
		"https://shop.example.test/account", // positive control
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", rawURL, 200, reviewUnkeyed,
				[]models.HeaderRecord{hdr("cache-control", "public, max-age=300")}, ""),
		})
		e := only(t, entries, VerdictUnkeyedCacheable)
		if e.Template != "/account" {
			t.Fatalf("%s: template = %q", rawURL, e.Template)
		}
		only(t, entries, VerdictCacheablePrivate)
	}
}
