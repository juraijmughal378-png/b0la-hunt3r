package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: dot-spelled Cache-Control directives
// evaded judgement in both directions — s.maxage lost
// the loud verdict and no.store was ignored, staying
// loud (underscore spellings were fixed 2026-12-26).
func TestReview20261228DotDirectives(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "s.maxage=60")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "public, no.store")}, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("dot-spelled no.store ignored, stayed loud: %+v", entries)
		}
	}
	// Positive control: plain spellings judge as before.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "s-maxage=60")}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)
}

// Review 2026-12-28: a reflected URL wearing a numeric
// character reference without its semicolon (which HTML
// attribute parsing still decodes) or a &Tab; entity
// (decoded, then removed by URL parsing) evaded the
// foreign-host scan.
func TestReview20261228EntityForeignHost(t *testing.T) {
	public := []models.HeaderRecord{hdr("cache-control", "public, max-age=300")}
	for _, body := range []string{
		`<a href="https&#58//evil.example.test/x">x</a>`,
		"<a href=\"https://&Tab;evil.example.test/x\">x</a>",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://shop.example.test/home", 200, nil, public, body),
		})
		only(t, entries, VerdictForeignHost)
	}
	// Positive control: the same spellings naming the own
	// host stay quiet.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200, nil, public,
			`<a href="https&#58//shop.example.test/x">x</a>`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictForeignHost {
			t.Fatalf("own host counted foreign: %+v", entries)
		}
	}
}

// Review 2026-12-28: a comma in an identity label forged
// a second identity, and hand-built Detail printed
// duplicate/bogus statuses verbatim.
func TestReview20261228CommaIdentityAndDetailStatuses(t *testing.T) {
	e := ex("GET", "https://shop.example.test/home", 200, reviewUnkeyed,
		[]models.HeaderRecord{hdr("cache-control", "public, max-age=300")}, "")
	e.IdentityLabel = "alice,bob"
	entries := Analyze([]models.Exchange{e})
	got := only(t, entries, VerdictUnkeyedCacheable)
	if len(got.Identities) != 1 || strings.Contains(got.Identities[0], "alice,bob") {
		t.Fatalf("comma identity forged a second identity: %+v", got)
	}
	hand := Entry{Verdict: VerdictUnkeyedCacheable, Headers: []string{"x-host"},
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200, 200, 99999, -1}}
	d := hand.Detail()
	if strings.Contains(d, "99999") || strings.Contains(d, "-1") ||
		strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built detail statuses inflated: %q", d)
	}
}
