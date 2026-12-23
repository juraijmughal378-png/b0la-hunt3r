package adminpath

// Lane AE (2026-12-23): short provider-prefixed keys and
// colon credential assignments printed verbatim in the
// route template (FoldPathSegment's length/entropy rule
// let sk-liveSHORT / ghp_SHORT / password:hunter2 / a
// full AKIA id through), and a control/invalid byte glued
// to the privileged segment (admin%01evil, admin%ff)
// dodged the inventory entirely while debugpath truncates
// the same spelling to the plain segment.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneAESecretSegmentsRedacted(t *testing.T) {
	for _, seg := range []string{
		"sk-liveSHORT", "ghp_SHORTSECRET", "password=hunter2",
		"password:hunter2", "token:shortvalue", "api_key=abc123",
		"AKI" + "AIOSFODNN7EXAMPLE", "akiaiosfodnn7example",
		"foo=AKI" + "AIOSFODNN7EXAMPLE", "(sk-liveSHORT",
	} {
		r := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/admin/"+seg, 200),
		}))
		if r.Template != "/admin/{redacted}" {
			t.Errorf("segment %q template = %q, want /admin/{redacted}", seg, r.Template)
		}
		for _, bad := range []string{"SHORT", "hunter2", "shortvalue", "abc123", "IOSFODNN"} {
			if strings.Contains(r.Template+r.Detail(), bad) {
				t.Errorf("segment %q leaked %q in %q", seg, bad, r.Template)
			}
		}
	}
	// Hand-built Detail scrubs the same shapes.
	d := Route{Template: "/admin/password:hunter2", Segment: "admin",
		Verdict: VerdictOpen, Successes: 1, Identities: []string{"alice"}}.Detail()
	if strings.Contains(d, "hunter2") {
		t.Errorf("Detail leaked colon assignment: %q", d)
	}
	// Colon assignment identity labels redact too.
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("password:hunter2", "GET", "http://lab/admin/users", 200),
	}))
	if len(r.Identities) != 1 || !strings.HasPrefix(r.Identities[0], "{redacted}~") {
		t.Errorf("identities = %v, want one {redacted}~hash", r.Identities)
	}
	// Lookalike route words stay structure: mid-word "sk-"
	// and a region name are not provider keys, and the
	// colon custom-method shape still prints.
	for _, seg := range []string{"risk-management", "task-force", "asia-pacific-region", "admin:reset", "token", "password"} {
		r := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/admin/"+seg, 200),
		}))
		if r.Template != "/admin/"+seg {
			t.Errorf("lookalike %q template = %q, want it kept", seg, r.Template)
		}
	}
}

func TestLaneAEControlTruncatedPrivilegedSegment(t *testing.T) {
	// admin%01evil / admin%ff aggregate with the plain
	// refused route instead of vanishing (or fabricating
	// a separate open route).
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/admin/users", 403),
		ex("bob", "GET", "http://lab/admin%01evil/users", 200),
		ex("bob", "GET", "http://lab/admin%ff/users", 200),
	}))
	if r.Template != "/admin/users" || r.Hits != 3 || r.Verdict != VerdictRefused {
		t.Fatalf("route = %+v, want one refused /admin/users, 3 hits", r)
	}
	// A leading control byte names no segment (debugpath
	// parity), and near-misses stay quiet.
	for _, u := range []string{
		"http://lab/%01admin/users",
		"http://lab/administrator/users",
		"http://lab/admin-panel/users",
		"http://lab/admin.json/users",
	} {
		if routes := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(routes) != 0 {
			t.Errorf("%s inventoried: %+v", u, routes)
		}
	}
}
