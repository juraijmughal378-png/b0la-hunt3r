package debugpath

// Lane AE (2026-12-23): shareable .env templates
// (.env.example/.sample/.template) were inventoried as
// debug_served .env surface while sensitivefile judges
// the same names shareable; and short provider-prefixed
// keys / colon credential assignments / a lowercased AKIA
// id printed verbatim in the endpoint template.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneAEShareableDotEnvTemplatesQuiet(t *testing.T) {
	for _, p := range []string{
		"/.env.example", "/.env.sample", "/.env.template",
		"/.env.example.bak", "/.env.production.example",
		"/.env.example:foo", "/app/.env.example",
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+p, 200),
		}); len(entries) != 0 {
			t.Errorf("%s inventoried: %+v", p, entries)
		}
	}
	// Real env variants stay debug surface, and a shareable
	// segment does not hide a later debug segment.
	for _, tc := range []struct{ path, kind string }{
		{"/.env", KindDotEnv}, {"/.env.local", KindDotEnv},
		{"/.env.production", KindDotEnv}, {"/.env.local.bak", KindDotEnv},
		{"/.env.example/actuator", KindActuator},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+tc.path, 200),
		})
		if len(entries) != 1 || entries[0].Kind != tc.kind {
			t.Errorf("%s entries = %+v, want one %s", tc.path, entries, tc.kind)
		}
	}
}

func TestLaneAESecretSegmentsRedacted(t *testing.T) {
	for _, seg := range []string{
		"sk-liveSHORT", "ghp_SHORTSECRET", "password=hunter2",
		"password:hunter2", "token:shortvalue",
		"AKI" + "AIOSFODNN7EXAMPLE", "foo=AKI" + "AIOSFODNN7EXAMPLE",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/actuator/"+seg, 200),
		})
		if len(entries) != 1 || entries[0].Endpoint != "https://api.example.test/actuator/{redacted}" {
			t.Errorf("segment %q entries = %+v, want redacted endpoint", seg, entries)
			continue
		}
		for _, bad := range []string{"SHORT", "short", "hunter2", "shortvalue", "IOSFODNN", "iosfodnn"} {
			if strings.Contains(entries[0].Endpoint+entries[0].Detail(), bad) {
				t.Errorf("segment %q leaked %q in %q", seg, bad, entries[0].Endpoint)
			}
		}
	}
	// Hand-built Detail scrubs the same shapes.
	d := Entry{Method: "GET", Kind: KindActuator, Verdict: VerdictServed,
		Endpoint:   "https://api.example.test/actuator/password:hunter2",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}.Detail()
	if strings.Contains(d, "hunter2") {
		t.Errorf("Detail leaked colon assignment: %q", d)
	}
	// Lookalike route words stay structure.
	for _, seg := range []string{"risk-management", "task-force", "asia-pacific-region"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/actuator/"+seg, 200),
		})
		if len(entries) != 1 || entries[0].Endpoint != "https://api.example.test/actuator/"+seg {
			t.Errorf("lookalike %q entries = %+v, want it kept", seg, entries)
		}
	}
	// Colon assignment identity labels redact too.
	entries := Analyze([]models.Exchange{
		ex("password:hunter2", "GET", "https://api.example.test/actuator", 200),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		!strings.HasPrefix(entries[0].Identities[0], "{redacted}~") {
		t.Errorf("entries = %+v, want one {redacted}~hash identity", entries)
	}
}
