package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var reviewUnkeyed = []models.HeaderRecord{hdr("x-forwarded-host", "")}

// Review 2026-12-26: disguised response header NAMES
// evaded the allowlisted-value lookup (models matches
// ASCII-exact), downgrading loud to quiet and hiding a
// covering Vary.
func TestReviewDisguisedResponseHeaderNames(t *testing.T) {
	// Fullwidth Cache-Control name: cacheable evidence lost.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("ｃache-control", "public, max-age=300")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	// Zero-width Vary name: the mitigation was missed and
	// the entry stayed loud.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{
				hdr("cache-control", "public, max-age=300"),
				hdr("va\u200bry", "x-forwarded-host"),
			}, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("disguised Vary missed, stayed loud: %+v", entries)
		}
	}

	// Fullwidth Age name: stored-and-reserved evidence lost.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("ａge", "")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)
}

// Review 2026-12-26: underscore directive spellings and
// dot-spelled unkeyed headers evaded judgement, in both
// directions (s_maxage lost, no_store ignored).
func TestReviewUnderscoreDirectivesAndDotHeader(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "s_maxage=60")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "public, no_store")}, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)

	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x.forwarded.host", "")},
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=300")}, ""),
	})
	e := only(t, entries, VerdictUnkeyedCacheable)
	if len(e.Headers) != 1 || e.Headers[0] != "x-forwarded-host" {
		t.Fatalf("dot-spelled header: %+v", e)
	}

	// Steering headers outside the original list.
	for _, name := range []string{"x-forwarded-protocol", "x-forwarded-ssl", "x-url"} {
		entries = Analyze([]models.Exchange{
			ex("GET", "https://shop.example.test/home", 200,
				[]models.HeaderRecord{hdr(name, "")},
				[]models.HeaderRecord{hdr("cache-control", "public, max-age=300")}, ""),
		})
		only(t, entries, VerdictUnkeyedCacheable)
	}
}

// Review 2026-12-26: foreign-host counting was fooled by
// a second @ in userinfo (own host counted foreign via
// the middle label), by math-bold own-host spelling, and
// inflated by trailing-dot respellings of one host.
func TestReviewForeignHostDisguises(t *testing.T) {
	public := []models.HeaderRecord{hdr("cache-control", "public, max-age=300")}
	// Own host after the last @: not foreign.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil, public,
			`<a href="https://a@b@shop.example.test/x">x</a>`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictForeignHost {
			t.Fatalf("double-@ own host counted foreign: %+v", entries)
		}
	}
	// Math-bold spelling of the own host: not foreign.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil, public,
			`<a href="https://\U0001d42c\U0001d421\U0001d428\U0001d429.example.test/x">x</a>`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictForeignHost {
			t.Fatalf("math-bold own host counted foreign: %+v", entries)
		}
	}
	// One foreign host, three spellings: count 1, and the
	// genuine signal still fires (positive control).
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil, public,
			`<a href="https://evil.example.test/a">1</a>`+
				`<a href="https://evil.example.test../b">2</a>`+
				`<a href="https://\U0001d41e\U0001d42f\U0001d422\U0001d425.example.test/c">3</a>`),
	})
	e := only(t, entries, VerdictForeignHost)
	if e.ForeignHosts != 1 {
		t.Fatalf("foreign host count inflated: %+v", e)
	}
	// Entity/unicode-escaped reflected URL still counts.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil, public,
			`{"u":"https://\u0065vil.example.test/x"}`),
	})
	only(t, entries, VerdictForeignHost)
}

// Review 2026-12-26: an accented private segment evaded
// the private-shape verdict.
func TestReviewAccentedPrivateSegment(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/accöunt", 200, nil,
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=300")}, ""),
	})
	only(t, entries, VerdictCacheablePrivate)
	if strings.Contains(entries[0].Template, "ö") {
		t.Fatalf("accented segment split template: %+v", entries[0])
	}
}
