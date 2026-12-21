package debugpath

// Hardening wave 37 (extra session, reviewer second pass):
// colon custom-method debug segments (actuator:env) must
// not dodge the inventory; unicode slash spellings
// separate like fullwidth ones and the ideographic full
// stop groups hosts like a dot; a secret-shaped hostname
// must not print in the Endpoint itself; credential
// assignments and glued provider keys in identity labels
// must not print; a hand-built Detail scheme is
// allowlisted to http(s) so it cannot carry a secret or
// inject a line.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave37ColonAndUnicodeSlashSegments(t *testing.T) {
	for _, tc := range []struct{ url, kind string }{
		{"https://api.example.test/actuator:env", KindActuator},
		{"https://api.example.test/debug:trace", KindDebug},
		{"https://api.example.test/actuator.json:env", KindActuator},
		{"https://api.example.test/api\u2044actuator", KindActuator},
		{"https://api.example.test/api\u2215actuator", KindActuator},
		{"https://api.example.test/api\u29f8actuator", KindActuator},
		{"https://api.example.test/api\u29f5actuator", KindActuator},
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", tc.url, 200)}))
		if e.Kind != tc.kind || e.Verdict != VerdictServed {
			t.Fatalf("%q entry = %+v, want kind %s served", tc.url, e, tc.kind)
		}
	}
	// Near misses stay ordinary: a colon alone invents nothing.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/environmental:prod", 200),
		ex("alice", "GET", "https://api.example.test/debugger:attach", 200),
	}); len(entries) != 0 {
		t.Fatalf("near misses inventoried: %+v", entries)
	}
	// Ideographic full stop groups with the dotted host.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("bob", "GET", "https://api\u3002example\u3002test/actuator", 403),
	}))
	if e.Hits != 2 || e.Endpoint != "https://api.example.test/actuator" {
		t.Fatalf("entry = %+v, want one grouped actuator row, 2 hits", e)
	}
}

func TestWave37SecretHostNotInEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://gh"+"p_1234567890abcdefghij.example.test/actuator", 200),
		ex("alice", "GET", "https://sk-live-9f8e7d6c.example.test/actuator", 403),
		ex("alice", "GET", "https://api.example.test/actuator", 200),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v, want 3 distinct hosts", entries)
	}
	for _, e := range entries {
		blob := e.Endpoint + "|" + e.Detail()
		for _, bad := range []string{"ghp_", "sk-live", "9f8e7d6c"} {
			if strings.Contains(blob, bad) {
				t.Fatalf("leaked %q in %q", bad, blob)
			}
		}
	}
}

func TestWave37AssignmentAndGluedKeyLabelsRedacted(t *testing.T) {
	for _, label := range []string{
		"password=hunter2secret",
		"api_key=shortvalue",
		"(token=shortvalue",
		"user=AKI" + "AIOSFODNN7EXAMPLE",
		"(AKI" + "AIOSFODNN7EXAMPLE",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex(label, "GET", "https://api.example.test/actuator", 200),
		}))
		blob := strings.Join(e.Identities, ",") + "|" + e.Detail()
		for _, bad := range []string{"hunter2secret", "shortvalue", "AKIA"} {
			if strings.Contains(blob, bad) {
				t.Fatalf("label %q leaked %q in %q", label, bad, blob)
			}
		}
		if len(e.Identities) != 1 || !strings.HasPrefix(e.Identities[0], "{redacted}~") {
			t.Fatalf("label %q identities = %v, want one {redacted}~hash", label, e.Identities)
		}
	}
}

func TestWave37DetailSchemeAllowlisted(t *testing.T) {
	for _, endpoint := range []string{
		"sk-live-9f8e7d6c://api.example.test/actuator",
		"x\nFAKE-LINE://api.example.test/actuator",
		"https:\\\\api.example.test\\actuator\\sk-live-9f8e7d6c",
	} {
		e := Entry{
			Method: "GET", Verdict: VerdictServed, Kind: KindActuator,
			Endpoint:   endpoint,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		}
		detail := e.Detail()
		for _, bad := range []string{"sk-live", "9f8e7d6c", "\n", "FAKE-LINE"} {
			if strings.Contains(detail, bad) {
				t.Fatalf("endpoint %q leaked %q in %q", endpoint, bad, detail)
			}
		}
	}
	// A real https endpoint still renders as itself.
	e := Entry{
		Method: "GET", Verdict: VerdictServed, Kind: KindActuator,
		Endpoint:   "HTTPS://api.example.test/actuator",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
	}
	if !strings.Contains(e.Detail(), "https://api.example.test/actuator") {
		t.Fatalf("detail = %q, want https endpoint preserved", e.Detail())
	}
}
