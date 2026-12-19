package adminpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func h19ex(label, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: url, Status: status}
}

func h19only(t *testing.T, routes []Route) Route {
	t.Helper()
	if len(routes) != 1 {
		t.Fatalf("want 1 route, got %d: %+v", len(routes), routes)
	}
	return routes[0]
}

func h19noLeak(t *testing.T, r Route, secrets ...string) {
	t.Helper()
	blob := r.Template + "|" + r.Segment + "|" + strings.Join(r.Identities, ",") +
		"|" + strings.Join(r.Methods, ",") + "|" + r.Detail()
	for _, s := range secrets {
		if strings.Contains(blob, s) {
			t.Errorf("leaked %q in %q", s, blob)
		}
	}
	for _, bad := range []string{"\u202e", "\u2066", "\u200b", "\u00ad", "\u2060", "\ufeff"} {
		if strings.Contains(blob, bad) {
			t.Errorf("format/bidi char %q in %q", bad, blob)
		}
	}
}

// Lookalike spellings of a privileged segment reach the same
// handler on folding frameworks and must not dodge the
// inventory; format/bidi bytes must not ride into output.
func TestH19LookalikePrivilegedSegments(t *testing.T) {
	for _, url := range []string{
		"http://lab/\uff41dmin/users",     // fullwidth a
		"http://lab/\u0430dmin/users",     // Cyrillic a
		"http://lab/ad\u200bmin/users",    // zero-width
		"http://lab/admin\u202e/users",    // bidi override
		"http://lab/admin\u00ad/users",    // soft hyphen
		"http://lab/\uff0fadmin/users",    // fullwidth slash separator
		"http://lab/api\uff3cadmin/users", // fullwidth backslash
		"http://lab/admin:reset",          // colon custom method
		"http://lab/\u0456nternal/users",  // Ukrainian i
		"http://lab/\u0455upport/users",   // Macedonian s
		"http://lab/c\u03bfnsole/users",   // Greek omicron
	} {
		r := h19only(t, Analyze([]models.Exchange{h19ex("alice", "GET", url, 200)}))
		if r.Verdict != VerdictOpen {
			t.Errorf("%q verdict = %s", url, r.Verdict)
		}
		h19noLeak(t, r)
	}
	// Lookalikes aggregate with the plain spelling, so a
	// refusal on one spelling clears the other.
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/users", 200),
		h19ex("bob", "GET", "http://lab/\uff41dmin/users", 403),
	}))
	if r.Hits != 2 || r.Verdict != VerdictRefused {
		t.Errorf("lookalike aggregation = %+v", r)
	}
	// Near misses stay quiet.
	for _, url := range []string{
		"http://lab/administrator/users",
		"http://lab/admin-panel/users",
		"http://lab/admin.json/users",
		"http://lab/users/admin-guide",
	} {
		if routes := Analyze([]models.Exchange{h19ex("alice", "GET", url, 200)}); len(routes) != 0 {
			t.Errorf("%q produced %+v", url, routes)
		}
	}
}

// Secret-shaped identity labels and recorded methods must
// never print; fullwidth write methods still count as writes.
func TestH19SecretLabelAndMethod(t *testing.T) {
	secret := "sk-live-9f8e7d6c5b4a"
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("ghp_1234567890abcdefghij", "GET", "http://lab/admin/users", 200),
		h19ex("alice@example.test", "Bearer "+secret, "http://lab/admin/users", 200),
		h19ex("bob", strings.Repeat("X", 500), "http://lab/admin/users", 200),
		h19ex("carol", "\uff30\uff2f\uff33\uff34", "http://lab/admin/users", 201), // fullwidth POST
	}))
	h19noLeak(t, r, secret, "ghp_1234567890abcdefghij", "alice@example.test", strings.Repeat("X", 100))
	if r.WriteSuccesses != 1 {
		t.Errorf("fullwidth POST write successes = %d, want 1 (%+v)", r.WriteSuccesses, r)
	}
}

// Identity spellings of one caller aggregate; invisible-only
// labels mint no identity.
func TestH19IdentityAggregation(t *testing.T) {
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("Alice", "GET", "http://lab/admin/users", 200),
		h19ex("alice", "GET", "http://lab/admin/users", 200),
		h19ex("\uff41lice", "GET", "http://lab/admin/users", 200),
		h19ex("alice\u00ad", "GET", "http://lab/admin/users", 200),
		h19ex("alice\u2060", "GET", "http://lab/admin/users", 200),
		h19ex("\u0430lice", "GET", "http://lab/admin/users", 200),
		h19ex("\u2060\u202e", "GET", "http://lab/admin/users", 200),
	}))
	if len(r.Identities) != 1 {
		t.Errorf("identities = %v, want one aggregated identity", r.Identities)
	}
	h19noLeak(t, r)
}

// A safe verb tunnelling a write via method override is a
// write success when it succeeds.
func TestH19MethodOverrideWrite(t *testing.T) {
	body := h19ex("alice", "POST", "http://lab/admin/users/42", 200)
	body.RequestBody = `{"_method":"DELETE"}`
	hdr := h19ex("alice", "GET", "http://lab/admin/users/43", 200)
	hdr.RequestHeaders = []models.HeaderRecord{{Name: "X-HTTP-Method-Override", Present: true}}
	// Header values are not recorded, so only query/body
	// carriers can prove the tunnel; the header exchange
	// must stay a plain read.
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/users/42?_method=DELETE", 200),
		h19ex("alice", "GET", "http://lab/admin/users/42?method_override=PUT", 200),
		body,
		hdr,
		h19ex("alice", "GET", "http://lab/admin/users/42?_method=GET", 200),
	}))
	if r.WriteSuccesses != 3 {
		t.Errorf("write successes = %d, want 3 (%+v)", r.WriteSuccesses, r)
	}
}

// Oversized and credential-glued segments are bounded and
// never printed verbatim.
func TestH19SegmentBoundsAndGlue(t *testing.T) {
	secret := "sk-live-9f8e7d6c5b4a"
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/"+strings.Repeat("a", 5000), 200),
	}))
	if len(r.Template) > 300 {
		t.Errorf("template unbounded: %d chars", len(r.Template))
	}
	for _, seg := range []string{"{" + secret + "}", "password=" + secret, "token:" + secret, "user:" + secret} {
		r := h19only(t, Analyze([]models.Exchange{
			h19ex("alice", "GET", "http://lab/admin/"+seg, 200),
		}))
		h19noLeak(t, r, secret)
	}
}

// Hand-built routes must not leak through Detail().
func TestH19DetailScrubsHandBuilt(t *testing.T) {
	secret := "sk-live-9f8e7d6c5b4a"
	r := Route{
		Template: "/admin/" + secret, Segment: "admin",
		Successes: 1, Verdict: VerdictOpen,
		Identities: []string{"ghp_1234567890abcdefghij", "alice\u202e"},
	}
	// The struct fields are the caller's own; Detail()
	// rendering is what must never print them.
	detail := r.Detail()
	for _, s := range []string{secret, "ghp_1234567890abcdefghij", "\u202e"} {
		if strings.Contains(detail, s) {
			t.Errorf("Detail leaked %q: %q", s, detail)
		}
	}
}
