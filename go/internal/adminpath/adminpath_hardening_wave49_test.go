package adminpath

// Hardening wave 49 (2026-12-17): identity/method padding,
// matrix-parameter segments, control-character template
// injection, backslash/dot-segment spellings.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave49IdentityAndMethodPadding(t *testing.T) {
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex(" alice ", " post ", "http://lab/admin/users", 200),
		ex("alice\nFAKE", "POST", "http://lab/admin/users", 200),
		ex("alice\u200b", "P OST", "http://lab/admin/users", 200),
		ex("", "POST", "http://lab/admin/users", 200),
	}))
	if !reflect.DeepEqual(r.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", r.Identities)
	}
	if !reflect.DeepEqual(r.Methods, []string{"POST"}) || r.WriteSuccesses != 4 {
		t.Fatalf("methods/write = %q/%d, want [POST]/4", r.Methods, r.WriteSuccesses)
	}
	if strings.Contains(r.Detail(), "\n") {
		t.Fatalf("detail injects lines: %q", r.Detail())
	}
}

func TestWave49MatrixParamSegments(t *testing.T) {
	// A matrix parameter glued to the privileged segment
	// does not make the route unprivileged, and its value
	// (a session id shape) never rides into the template.
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/admin;jsessionid=SHORTSECRET/users", 200),
		ex("alice", "GET", "http://lab/admin/users;jsessionid=SHORTSECRET", 403),
	}))
	if r.Template != "/admin/users" || r.Verdict != VerdictRefused {
		t.Fatalf("route = %+v, want one refused /admin/users", r)
	}
	if strings.Contains(r.Template+r.Detail(), "SHORTSECRET") {
		t.Fatalf("matrix value leaked: %+v", r)
	}
}

func TestWave49ControlSegmentInjection(t *testing.T) {
	for _, raw := range []string{
		"http://lab/admin/%0aFAKE",
		"http://lab/admin/users%00",
		"http://lab/admin/%1b%5b31mred",
	} {
		r := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		for _, c := range []string{"\n", "\x00", "\x1b"} {
			if strings.Contains(r.Template, c) || strings.Contains(r.Detail(), c) {
				t.Fatalf("%q leaked control %q into %+v", raw, c, r)
			}
		}
	}
}

func TestWave49BackslashAndDotSpellings(t *testing.T) {
	// Backslash separators and dot segments reach the same
	// handler; they must aggregate with the canonical
	// spelling instead of fabricating a separate open route
	// beside a refused one.
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", `http://lab\api\admin\users`, 200),
		ex("alice", "GET", "http://lab/api/./admin/users", 200),
		ex("alice", "GET", "http://lab/api/x/../admin/users", 200),
		ex("alice", "GET", "http://lab/api/admin/users", 403),
	}))
	if r.Template != "/api/admin/users" || r.Verdict != VerdictRefused || r.Hits != 4 {
		t.Fatalf("route = %+v, want one refused /api/admin/users with 4 hits", r)
	}
}

func TestWave49LookalikesQuietAndDeterminism(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/administrator/users", 200),
		ex("alice", "GET", "http://lab/admin-panel/users", 200),
		ex("alice", "GET", "http://lab/users?next=/admin", 200),
		ex("alice", "GET", "http://lab/users#/admin", 200),
		ex("alice", "GET", "http://lab/admin/users", 200),
	}
	a := Analyze(exchanges)
	if len(a) != 1 || a[0].Template != "/admin/users" {
		t.Fatalf("routes = %+v, want only /admin/users", a)
	}
	reversed := make([]models.Exchange, len(exchanges))
	for i, e := range exchanges {
		reversed[len(exchanges)-1-i] = e
	}
	if b := Analyze(reversed); !reflect.DeepEqual(a, b) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", a, b)
	}
	// Huge path stays bounded and quiet when unprivileged.
	big := "http://lab/" + strings.Repeat("segment/", 20000) + "thing"
	if routes := Analyze([]models.Exchange{ex("alice", "GET", big, 200)}); len(routes) != 0 {
		t.Fatalf("huge unprivileged path produced %+v", routes)
	}
}
