package pathnorm

// Hardening wave 14 AL (2026-12-20): identity case
// folding, tab/C0 cleanup in scheme+authority, inet_aton
// and IPv4-mapped host scope folding, overlong UTF-8
// dot/semicolon shapes, compound credential-pair
// redaction, bounded templates.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w14alOnly(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestWave14ALIdentityCaseFolds(t *testing.T) {
	// "Alice" refused, "alice" served the variant: one
	// account, so the canonical-refused verdict fires
	// and the identity renders folded, once.
	e := w14alOnly(t, Analyze([]models.Exchange{
		ex("Alice", "GET", "https://example.test/admin", 403),
		ex("alice", "GET", "https://example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud {
		t.Fatalf("entry = %+v, want loud canonical-refused", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %v, want [alice]", e.Identities)
	}
}

func TestWave14ALTabAndC0InSchemeAuthority(t *testing.T) {
	// Browsers strip tab/CR/LF anywhere in a URL and
	// leading C0 controls before parsing: these spellings
	// scope to example.test, so the canonical refusal
	// promotes the variant instead of splitting evidence
	// or mangling the template into a relative path.
	for _, variant := range []string{
		"https://exam\tple.test//admin",
		"ht\ttps://example.test//admin",
		"https://example.test\r//admin",
		"\x01https://example.test//admin",
		"//exam\tple.test//admin",
	} {
		e := w14alOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://example.test/admin", 403),
			ex("alice", "GET", variant, 200),
		}))
		if e.Template != "/admin" ||
			e.Verdict != VerdictVariantServedCanonicalRefused {
			t.Fatalf("%q: entry = %+v, want loud /admin canonical-refused", variant, e)
		}
	}
	// A tab in the path itself is still the control_char
	// shape, not silently cleaned away.
	e := w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/ad\tmin", 200),
	}))
	if !hasShape(e, ShapeControlChar) {
		t.Fatalf("shapes = %v, want control_char for path tab", e.Shapes)
	}
}

func TestWave14ALHostScopeIPSpellings(t *testing.T) {
	// Non-loopback inet_aton and IPv4-mapped spellings
	// name the same host as the dotted quad: one scope.
	for _, pair := range [][2]string{
		{"https://8.8.8.8/admin", "https://0x08080808//admin"},
		{"https://8.8.8.8/admin", "https://8.8.2056//admin"},
		{"https://8.8.8.8/admin", "https://[::ffff:8.8.8.8]//admin"},
		{"https://8.8.8.8/admin", "https://010.010.010.010//admin"},
	} {
		e := w14alOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 403),
			ex("alice", "GET", pair[1], 200),
		}))
		if e.Verdict != VerdictVariantServedCanonicalRefused {
			t.Fatalf("%q vs %q: entry = %+v, want canonical-refused", pair[0], pair[1], e)
		}
	}
	// A genuinely different host still scopes apart.
	e := w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://8.8.8.8/admin", 403),
		ex("alice", "GET", "https://8.8.8.9//admin", 200),
	}))
	if e.Verdict != VerdictVariantServed || e.CanonicalRefused != 0 {
		t.Fatalf("entry = %+v, want served with no cross-host evidence", e)
	}
}

func TestWave14ALOverlongDotAndSemicolon(t *testing.T) {
	// %c0%ae%c0%ae is an overlong-UTF-8 ".." segment:
	// previously invisible (no entry at all), now the
	// loud dotdot shape on the resolved template.
	e := w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/public/%c0%ae%c0%ae/admin", 200),
	}))
	if e.Template != "/admin" || !e.Loud || !hasShape(e, ShapeDotDotSegment) {
		t.Fatalf("entry = %+v, want loud dotdot /admin", e)
	}
	// A single overlong dot is the quiet encoded_dot.
	e = w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/%c0%ae/admin", 200),
	}))
	if e.Template != "/admin" || !hasShape(e, ShapeEncodedDot) {
		t.Fatalf("entry = %+v, want encoded_dot /admin", e)
	}
	// %c0%bb is an overlong ';': matrix parameter, and
	// the value after it never reaches the template.
	e = w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin%c0%bbjsessionid=secretvalue", 200),
	}))
	if e.Template != "/admin" || !hasShape(e, ShapeMatrixParam) ||
		strings.Contains(e.Template+e.Detail(), "secretvalue") {
		t.Fatalf("entry = %+v detail=%q, want matrix_param /admin, value-free", e, e.Detail())
	}
}

func TestWave14ALCompoundCredentialPairsRedacted(t *testing.T) {
	for _, seg := range []string{
		"private_key:hunter2x", "private-key:hunter2x",
		"api-key:hunter2x", "x-api-key:hunter2x",
		"refresh_token:hunter2x", "session_id:hunter2x",
		"private_key=hunter2x", "refresh_token=hunter2x",
	} {
		e := w14alOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://example.test//"+seg, 200),
		}))
		if strings.Contains(e.Template+e.Detail(), "hunter2x") {
			t.Fatalf("%q leaked: template=%q detail=%q", seg, e.Template, e.Detail())
		}
	}
	// Ordinary structure stays readable.
	e := w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test//password-reset", 200),
	}))
	if e.Template != "/password-reset" {
		t.Fatalf("template = %q, want /password-reset", e.Template)
	}
}

func TestWave14ALTemplateBounded(t *testing.T) {
	deep := "https://example.test//" + strings.Repeat("segment/", 200) + "admin"
	e := w14alOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", deep, 200),
	}))
	if len([]rune(e.Template)) > 521 {
		t.Fatalf("template unbounded: %d runes", len([]rune(e.Template)))
	}
	// Distinct long routes sharing the capped prefix
	// stay distinct groups via the hash suffix.
	other := "https://example.test//" + strings.Repeat("segment/", 200) + "other"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", deep, 200),
		ex("alice", "GET", other, 200),
	})
	if len(entries) != 2 || entries[0].Template == entries[1].Template {
		t.Fatalf("entries = %+v, want 2 distinct bounded templates", entries)
	}
}
