package adminpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261226DisguisedSegmentAndMethod(t *testing.T) {
	for _, u := range []string{
		"https://lab.test/𝐚dmin/users",
		"https://lab.test/ᴀdmin/users",
		"https://lab.test/ⓐdmin/users",
		"https://lab.test/admin\u0301/users",
		"https://lab.test/🄰dmin/users",
	} {
		routes := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(routes) != 1 || routes[0].Verdict != VerdictOpen {
			t.Errorf("%q: routes=%+v, want one open", u, routes)
		}
	}
	routes := Analyze([]models.Exchange{ex("alice", "𝐃𝐄𝐋𝐄𝐓𝐄", "https://lab.test/admin/users/42", 200)})
	if len(routes) != 1 || routes[0].WriteSuccesses != 1 {
		t.Errorf("math write method: %+v, want one write success", routes)
	}
	if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/administrator/users", 200)}); len(got) != 0 {
		t.Errorf("ordinary segment: %+v, want none", got)
	}
	routes = Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/admin/users", 200),
		ex("𝐚lice", "GET", "https://lab.test/admin/users", 200),
	})
	if len(routes) != 1 || len(routes[0].Identities) != 1 {
		t.Errorf("identity twin: %+v, want one identity", routes)
	}
}

func TestReview20261226SecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "npm_abc123secret", "hf_abc123secret", "sk_live_abc123", "rk_live_abc123", "alice,bob", "alice@localhost"} {
		routes := Analyze([]models.Exchange{ex(label, "GET", "https://lab.test/admin/users", 200)})
		if len(routes) != 1 {
			t.Fatalf("%q: %+v", label, routes)
		}
		joined := strings.Join(routes[0].Identities, ",") + routes[0].Detail()
		if strings.Contains(joined, label) || strings.Contains(joined, "abc123") {
			t.Errorf("label %q leaked: %s", label, joined)
		}
	}
	for _, seg := range []string{"whsec_abc123secret", "usr_41", "42.json", "doc-9", "alice@localhost"} {
		routes := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/admin/"+seg, 200)})
		if len(routes) != 1 {
			t.Fatalf("%q: %+v", seg, routes)
		}
		if strings.Contains(routes[0].Template, seg) {
			t.Errorf("segment %q leaked in template %q", seg, routes[0].Template)
		}
	}
	routes := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/admin/users", 200)})
	if len(routes) != 1 || routes[0].Template != "/admin/users" {
		t.Errorf("control: %+v", routes)
	}
}

func TestReview20261226OriginPooling(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/admin/users", 403),
		ex("bob", "GET", "https://еxample.test/admin/users", 200),
	})
	if len(routes) != 2 {
		t.Errorf("homograph host pooled: %+v, want 2 routes", routes)
	}
	routes = Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--mnchen-3ya.test/admin/users", 403),
		ex("bob", "GET", "https://münchen.test/admin/users", 200),
	})
	if len(routes) != 1 || routes[0].Hits != 2 {
		t.Errorf("punycode/unicode split: %+v, want 1 route 2 hits", routes)
	}
	routes = Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.1/admin/users", 403),
		ex("bob", "GET", "http://localhost/admin/users", 200),
		ex("carol", "GET", "http://2130706433/admin/users", 200),
	})
	if len(routes) != 1 || routes[0].Hits != 3 {
		t.Errorf("aton loopback split: %+v, want 1 route 3 hits", routes)
	}
}

func TestReview20261226HandBuiltDetail(t *testing.T) {
	r := Route{Template: "/admin/users", Segment: "admin", Verdict: VerdictOpen,
		Identities: []string{"alice", "alice"}, Successes: 2}
	if d := r.Detail(); strings.Contains(d, "alice, alice") {
		t.Errorf("duplicate identities inflate detail: %s", d)
	}
	r = Route{Template: "/admin/users", Segment: "admin", Verdict: VerdictOpen,
		Identities: []string{"alice"}, Successes: 1}
	if d := r.Detail(); !strings.Contains(d, "served 1 success") {
		t.Errorf("control detail: %s", d)
	}
}
