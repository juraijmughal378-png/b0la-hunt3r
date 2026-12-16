package pathnorm

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 10 (2026-12-16): canonical-refused evidence
// is only a bypass telltale on the same host. A refusal on
// one host must not promote a variant served on another, and
// twin shapes need their twin on the same host.
func TestHardeningCrossHostEvidence(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/admin", 403),
		ex("alice", "GET", "https://b.example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServed || e.CanonicalRefused != 0 {
		t.Fatalf("cross-host promotion: %+v", e)
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/admin", 200),
		ex("alice", "GET", "https://b.example.test/admin/", 200),
	}); len(got) != 0 {
		t.Fatalf("cross-host trailing twin: %+v", got)
	}
	// Same host still promotes (existing behaviour, pinned here
	// beside the cross-host case).
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/admin", 403),
		ex("alice", "GET", "https://a.example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud {
		t.Fatalf("same-host promotion lost: %+v", e)
	}
}

// Authority spelling: "://" later in a path is path text, not
// a scheme; backslash authorities are authorities a browser
// resolves, not path segments.
func TestHardeningAuthoritySpellings(t *testing.T) {
	// The "//" inside the path is a double-slash spelling,
	// but the template must keep the redirect prefix — the
	// embedded "://" is path text, not a second authority
	// that resets the path to /admin.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/redirect/https://example.test/admin", 200),
	})
	if len(got) != 1 || got[0].Template != "/redirect/https:/example.test/admin" {
		t.Fatalf("path :// read as authority: %+v", got)
	}
	for _, raw := range []string{
		`https:\\api.example.test\admin`,
		`\\api.example.test\admin`,
		`https:/\api.example.test/admin`,
	} {
		// Served beside its canonical twin refused: the
		// backslash spelling is a variant of /admin.
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/admin", 403),
			ex("alice", "GET", raw, 200),
		})
		if len(entries) != 1 || entries[0].Template != "/admin" ||
			entries[0].Verdict != VerdictVariantServedCanonicalRefused {
			t.Fatalf("%q: %+v", raw, entries)
		}
	}
}

// Encoded matrix parameters and encoded dotdot segments are
// the same disagreements as their raw spellings; overlong,
// %u and unicode slash spellings some stacks fold to '/'
// must inventory instead of passing as ordinary segments.
func TestHardeningEncodedShapes(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin%3bjsessionid=secretvalue", 200),
	}))
	if !hasShape(e, ShapeMatrixParam) || e.Template != "/admin" ||
		strings.Contains(fmt.Sprintf("%+v %s", e, e.Detail()), "secretvalue") {
		t.Fatalf("encoded matrix: %+v", e)
	}
	// Corrects the intrinsic-shape pin: %2e%2e is a dotdot
	// segment spelled with encoded dots, so it is loud.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/api/%2e%2e/admin", 200),
	}))
	if !e.Loud || !hasShape(e, ShapeDotDotSegment) || e.Template != "/admin" {
		t.Fatalf("encoded dotdot: %+v", e)
	}
	for _, raw := range []string{
		"https://api.example.test/api%c0%af..%c0%afadmin",
		"https://api.example.test/api%u002f..%u002fadmin",
		"https://api.example.test/api／..／admin",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)})
		if len(entries) != 1 || entries[0].Template != "/admin" {
			t.Fatalf("%q: %+v", raw, entries)
		}
	}
}

// Decoded control characters must never ride into a template
// (log forging), and many identities on one variant group
// correctly.
func TestHardeningControlCharsAndHuge(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test//admin%0aInjected-Log-Line", 200),
	}))
	if strings.ContainsAny(e.Template+e.Detail(), "\n\r\x00") {
		t.Fatalf("control char in template/detail: %q", e.Template)
	}
	exchanges := []models.Exchange{}
	for i := 0; i < 2000; i++ {
		exchanges = append(exchanges,
			ex(fmt.Sprintf("user-%d", i), "GET", "https://api.example.test//admin", 200))
	}
	e = only(t, Analyze(exchanges))
	if e.Hits != 2000 || len(e.Identities) != 2000 {
		t.Fatalf("huge grouping: hits=%d identities=%d", e.Hits, len(e.Identities))
	}
}
