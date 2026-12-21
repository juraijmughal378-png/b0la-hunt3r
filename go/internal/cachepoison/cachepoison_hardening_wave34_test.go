package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var wave34Public = []models.HeaderRecord{hdr("cache-control", "public, max-age=300")}

// Wave34 CG (reviewer second pass): trailing browser
// padding trims like leading padding, and case
// spellings of an exact private segment are one
// template (/Account = /account).
func TestWave34PaddedURLAndPrivateCaseGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/Account", 200, nil, wave34Public, ""),
		ex("GET", "https://app.example.test/account  ", 200, nil, wave34Public, ""),
		ex("GET", "https://app.example.test/account", 200, nil, wave34Public, ""),
	})
	e := only(t, entries, VerdictCacheablePrivate)
	if len(entries) != 1 || e.Template != "/account" || e.Hits != 3 {
		t.Fatalf("padded/case spellings split: %+v", entries)
	}
}

// Wave34 CG: an encoded separator stays inside its
// segment — /foo%2faccount judges private (an origin
// decoding it routes there) but its template re-escapes
// the separator and never merges with /foo/account.
func TestWave34EncodedSeparatorNotForged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/foo%2faccount", 200, nil, wave34Public, ""),
		ex("GET", "https://app.example.test/foo%5caccount", 200, nil, wave34Public, ""),
		ex("GET", "https://app.example.test/foo/account", 200, nil, wave34Public, ""),
	})
	if len(entries) != 3 {
		t.Fatalf("encoded separator merged/missed: %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Verdict != VerdictCacheablePrivate {
			t.Fatalf("entry not private shape: %+v", e)
		}
		seen[e.Template] = true
	}
	for _, want := range []string{"/foo%2Faccount", "/foo%5Caccount", "/foo/account"} {
		if !seen[want] {
			t.Fatalf("template %q missing from %v", want, seen)
		}
	}
}

// Wave34 CG: lookalike/format spellings of an unkeyed
// header name still judge unkeyed, and a lookalike
// spelling in Vary still covers it.
func TestWave34HeaderNameLookalikes(t *testing.T) {
	for _, name := range []string{
		"x-forwarded-\thost", "x-forwarded-host:",
		"ｘ-forwarded-host", "x\u200b-forwarded-host",
		"X_Forwarded_Host",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200,
				[]models.HeaderRecord{hdr(name, "")}, wave34Public, ""),
		})
		only(t, entries, VerdictUnkeyedCacheable)
	}
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/page", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{
				hdr("cache-control", "public, max-age=300"),
				hdr("vary", "ｘ-forwarded-host"),
			}, ""),
	})
	for _, e := range entries {
		if e.Verdict == VerdictUnkeyedCacheable {
			t.Fatalf("lookalike Vary did not cover: %+v", entries)
		}
	}
	only(t, entries, VerdictUnkeyedPresent)
}

// Wave34 CG: entity-spelled colon/slashes and a tab
// inside the authority are spellings a browser
// navigates to the foreign host, so the reflection
// scan judges them foreign.
func TestWave34ForeignHostEntityAndTabSpellings(t *testing.T) {
	for _, body := range []string{
		`<a href="https&#58;//evil.example.net/x">x</a>`,
		`<a href="https:&sol;&sol;evil.example.net/x">x</a>`,
		"<a href=\"https://\tevil.example.net/x\">x</a>",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200, nil, wave34Public, body),
		})
		e := only(t, entries, VerdictForeignHost)
		if e.ForeignHosts != 1 || strings.Contains(e.Detail(), "evil") {
			t.Fatalf("body %q: %+v %q", body, e, e.Detail())
		}
	}
}

// Wave34 CG: Detail re-scrubbing a stored truncated-
// hash identity is idempotent (cachedeception parity) —
// the label in Detail is the label Analyze stored.
func TestWave34IdentityDetailIdempotent(t *testing.T) {
	e0 := ex("GET", "https://app.example.test/account", 200, nil, wave34Public, "")
	e0.IdentityLabel = strings.Repeat("ab-", 100)
	entries := Analyze([]models.Exchange{e0})
	e := only(t, entries, VerdictCacheablePrivate)
	if len(e.Identities) != 1 || !strings.Contains(e.Detail(), e.Identities[0]) {
		t.Fatalf("detail identity not idempotent: stored %q detail %q",
			e.Identities, e.Detail())
	}
}
