package pathnorm

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave45 DC reviewer second pass: lookalike/format-char
// path spellings folded to the plain template but carried
// no shape, so a served ａdmin beside a refused /admin for
// the same identity produced no entry at all.
func TestWave45DCLookalikeCharShape(t *testing.T) {
	for _, raw := range []string{
		"https://example.test/ａdmin",          // fullwidth
		"https://example.test/аdmin",          // Cyrillic homoglyph
		"https://example.test/adm\u200bin",    // zero-width space
		"https://example.test/%ef%bd%81dmin",  // percent-encoded fullwidth
		"https://example.test/adm%e2%80%8bin", // percent-encoded ZWSP
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 200)}))
		if e.Template != "/admin" || !hasShape(e, ShapeLookalikeChar) ||
			e.Verdict != VerdictVariantServed || e.Loud {
			t.Errorf("%q: %+v, want quiet lookalike_char on /admin", raw, e)
		}
	}
	// The bypass telltale: canonical refused, lookalike
	// served, same identity — loud.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin", 403),
		ex("alice", "GET", "https://example.test/ａdmin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud ||
		e.CanonicalRefused != 1 {
		t.Fatalf("pair: %+v, want loud canonical-refused", e)
	}
	// Plain unicode that imitates nothing stays canonical.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/café", 200),
	}); len(entries) != 0 {
		t.Fatalf("café entries = %+v, want none", entries)
	}
}

// An encoded ?/# inside a segment was invisible and split
// the template from the canonical route.
func TestWave45DCEncodedDelimiterShape(t *testing.T) {
	for _, raw := range []string{
		"https://example.test/admin%3fdebug=1",
		"https://example.test/admin%23section",
		"https://example.test/admin%u003fdebug=1",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 200)}))
		if e.Template != "/admin" || !hasShape(e, ShapeEncodedDelimiter) || e.Loud {
			t.Errorf("%q: %+v, want quiet encoded_delimiter on /admin", raw, e)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin", 401),
		ex("alice", "GET", "https://example.test/admin%3fdebug=1", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud {
		t.Fatalf("pair: %+v, want loud canonical-refused", e)
	}
}

// Fullwidth authority separators and a homoglyph punycode
// host scoped as different hosts, splitting evidence.
func TestWave45DCAuthorityLookalikeScope(t *testing.T) {
	for _, raw := range []string{
		"https://example.test：443/admin",
		"https://user＠example.test/admin",
		"https://ｅｘａｍｐｌｅ.test/admin",
	} {
		if _, host, ok := rawPathHost(raw); !ok || host != "example.test" {
			t.Errorf("%q host = %q ok=%v, want example.test", raw, host, ok)
		}
	}
	if _, host, _ := rawPathHost("https://xn--80ak6aa92e.com/admin"); host != "apple.com" {
		t.Errorf("homoglyph punycode host = %q, want apple.com", host)
	}
	// Evidence joins across the spellings.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin", 403),
		ex("alice", "GET", "https://example.test：443//admin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused {
		t.Fatalf("cross-spelling pair: %+v", e)
	}
}

// Hand-built Detail must not repeat shapes/identities or
// print impossible statuses.
func TestWave45DCDetailDedup(t *testing.T) {
	e := Entry{Verdict: VerdictVariantServed,
		Shapes:     []string{ShapeDoubleSlash, ShapeDoubleSlash, ShapeLookalikeChar},
		Identities: []string{"alice", "ALICE", "ａlice"},
		Statuses:   []int{200, 200, -1, 99999}, Hits: 1, VariantHits: 1}
	d := e.Detail()
	if strings.Count(d, "double_slash") != 1 ||
		strings.Count(d, "alice") != 1 ||
		strings.Contains(d, "-1") || strings.Contains(d, "99999") {
		t.Fatalf("detail = %q", d)
	}
	if !strings.Contains(d, "lookalike_char") {
		t.Fatalf("detail missing new shape: %q", d)
	}
}
