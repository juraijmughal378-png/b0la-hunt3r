package adminpath

// Hardening wave 37 (extra session, reviewer second pass):
// browser-stripped tab/newline bytes inside a privileged
// segment must not dodge the inventory; unicode slash
// spellings separate like fullwidth ones; case-shaped
// provider keys (AKIA/ASIA/AIza) and credential assignments
// in identity labels must not print (the label was
// lowercased before the case-sensitive prefix check); an
// empty _method must not block a real method_override; an
// empty method is not recorded as a method.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave37BrowserStrippedBytesAndUnicodeSlash(t *testing.T) {
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/users", 200),
		h19ex("bob", "GET", "http://lab/ad\tmin/users", 403),
		h19ex("bob", "GET", "http://lab/ad\nmin/users", 403),
		h19ex("bob", "GET", "http://lab/ad\rmin/users", 403),
		h19ex("bob", "GET", " \x01http://lab/admin/users", 403),
	}))
	if r.Template != "/admin/users" || r.Hits != 5 || r.Verdict != VerdictRefused {
		t.Fatalf("route = %+v, want one /admin/users refused row, 5 hits", r)
	}
	for _, u := range []string{
		"http://lab/api\u2044admin/users", // fraction slash
		"http://lab/api\u2215admin/users", // division slash
		"http://lab/api\u29f8admin/users", // big solidus
		"http://lab/api\u29f5admin/users", // reverse solidus
	} {
		r := h19only(t, Analyze([]models.Exchange{h19ex("alice", "GET", u, 200)}))
		if r.Segment != "admin" {
			t.Fatalf("%q segment = %q, want admin", u, r.Segment)
		}
	}
}

func TestWave37CaseShapedKeyAndAssignmentLabelsRedacted(t *testing.T) {
	labels := []string{
		"AKI" + "AIOSFODNN7EXAMPLE",
		"(AKI" + "AIOSFODNN7EXAMPLE",
		"user=AKI" + "AIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
		"AIzaSyA1234567890abcdefghijklmnopqrstu",
		"password=hunter2secret",
		"api_key=shortvalue",
		"(token=shortvalue",
	}
	for _, label := range labels {
		r := h19only(t, Analyze([]models.Exchange{
			h19ex(label, "GET", "http://lab/admin/users", 200),
		}))
		blob := strings.Join(r.Identities, ",") + "|" + r.Detail()
		for _, bad := range []string{
			"AKIA", "akia", "ASIA", "asiaios", "AIza", "aiza",
			"hunter2secret", "shortvalue",
		} {
			if strings.Contains(blob, bad) {
				t.Fatalf("label %q leaked %q in %q", label, bad, blob)
			}
		}
		if len(r.Identities) != 1 || !strings.HasPrefix(r.Identities[0], "{redacted}~") {
			t.Fatalf("label %q identities = %v, want one {redacted}~hash", label, r.Identities)
		}
	}
	// Ordinary labels still print, case folded as before.
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("Alice", "GET", "http://lab/admin/users", 200),
	}))
	if len(r.Identities) != 1 || r.Identities[0] != "alice" {
		t.Fatalf("identities = %v, want [alice]", r.Identities)
	}
}

func TestWave37EmptyOverrideDoesNotBlockRealOne(t *testing.T) {
	for _, u := range []string{
		"http://lab/admin/users/42?_method=&method_override=DELETE",
		"http://lab/admin/users/42?_method=%20&method_override=DELETE",
		"http://lab/admin/users/42?_method=&_method=DELETE",
	} {
		r := h19only(t, Analyze([]models.Exchange{h19ex("alice", "GET", u, 200)}))
		if len(r.Methods) != 1 || r.Methods[0] != "DELETE" || r.WriteSuccesses != 1 {
			t.Fatalf("%s route = %+v, want DELETE write", u, r)
		}
	}
	for _, body := range []string{
		`{"_method":"","method_override":"DELETE"}`,
		"_method=&method_override=DELETE",
	} {
		e := h19ex("alice", "GET", "http://lab/admin/users/42", 200)
		e.RequestBody = body
		r := h19only(t, Analyze([]models.Exchange{e}))
		if len(r.Methods) != 1 || r.Methods[0] != "DELETE" || r.WriteSuccesses != 1 {
			t.Fatalf("body %q route = %+v, want DELETE write", body, r)
		}
	}
	// A real _method still wins over method_override.
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/users/42?_method=PUT&method_override=DELETE", 200),
	}))
	if len(r.Methods) != 1 || r.Methods[0] != "PUT" {
		t.Fatalf("route = %+v, want PUT", r)
	}
}

func TestWave37EmptyMethodNotRecorded(t *testing.T) {
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "", "http://lab/admin/users", 200),
		h19ex("bob", "GET", "http://lab/admin/users", 403),
	}))
	if len(r.Methods) != 1 || r.Methods[0] != "GET" || r.Hits != 2 {
		t.Fatalf("route = %+v, want methods [GET], 2 hits", r)
	}
}
