package pathnorm

// Hardening wave 49 (2026-12-17): identity/method padding,
// authority host canonicalisation (default port, percent
// host, loopback spellings), IIS/overlong encoded shapes,
// raw control characters, excess authority slashes.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave49Only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestWave49IdentityAndMethodPadding(t *testing.T) {
	e := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin", 403),
		ex(" alice ", "G ET", "https://example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud {
		t.Fatalf("entry = %+v, want loud canonical-refused", e)
	}
	e = wave49Only(t, Analyze([]models.Exchange{
		ex("alice\nFAKE", "GET", "https://example.test//admin", 200),
	}))
	if len(e.Identities) != 1 || e.Identities[0] != "alice" ||
		strings.Contains(e.Detail(), "\n") {
		t.Fatalf("entry = %+v, want clean alice identity", e)
	}
}

func TestWave49AuthorityHostCanonicalisation(t *testing.T) {
	// The same authority spelled with its default port, a
	// percent-encoded host, or a loopback alias is one
	// host scope: a canonical refusal there bears on the
	// variant.
	for _, pair := range [][2]string{
		{"https://example.test:443/admin", "https://example.test//admin"},
		{"http://example.test:80/admin", "http://example.test//admin"},
		{"https://%65xample.test/admin", "https://example.test//admin"},
		{"https://127.0.0.1/admin", "https://localhost//admin"},
		{"https://[::1]/admin", "https://127.1//admin"},
	} {
		e := wave49Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 403),
			ex("alice", "GET", pair[1], 200),
		}))
		if e.Verdict != VerdictVariantServedCanonicalRefused {
			t.Fatalf("%q vs %q: entry = %+v, want canonical-refused", pair[0], pair[1], e)
		}
	}
	// A non-default port is still a different origin.
	e := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test:8443/admin", 403),
		ex("alice", "GET", "https://example.test//admin", 200),
	}))
	if e.Verdict == VerdictVariantServedCanonicalRefused {
		t.Fatalf("entry = %+v, non-default port must not promote", e)
	}
}

func TestWave49EncodedSeparatorShapes(t *testing.T) {
	for _, raw := range []string{
		"https://example.test/%u2215admin",
		"https://example.test/%uff0fadmin",
		"https://example.test/%c0%9cadmin",
		"https://example.test/%u005cadmin",
	} {
		e := wave49Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		if e.Template != "/admin" || len(e.Shapes) == 0 {
			t.Fatalf("%q: entry = %+v, want /admin variant", raw, e)
		}
	}
}

func TestWave49ControlCharacters(t *testing.T) {
	// Browsers strip raw tab/newline from URLs; a spelling
	// carrying one is a variant of the canonical path, and
	// a canonical refusal for the same identity promotes it.
	e := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin", 403),
		ex("alice", "GET", "https://example.test/ad\tmin", 200),
	}))
	if e.Template != "/admin" || e.Verdict != VerdictVariantServedCanonicalRefused {
		t.Fatalf("entry = %+v, want loud /admin canonical-refused", e)
	}
	if !hasShape(e, ShapeControlChar) {
		t.Fatalf("shapes = %v, want control_char", e.Shapes)
	}
	e = wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin%0a", 200),
	}))
	if !hasShape(e, ShapeControlChar) {
		t.Fatalf("shapes = %v, want control_char for %%0a", e.Shapes)
	}
}

func TestWave49ExcessAuthoritySlashes(t *testing.T) {
	for _, raw := range []string{
		"https:////example.test/admin",
		"https:///example.test/admin",
	} {
		e := wave49Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		if e.Template != "/admin" || !hasShape(e, ShapeDoubleSlash) {
			t.Fatalf("%q: entry = %+v, want /admin double_slash", raw, e)
		}
	}
	// The ordinary authority spelling stays canonical.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin", 200),
	}); len(entries) != 0 {
		t.Fatalf("canonical URL produced %+v", entries)
	}
}
