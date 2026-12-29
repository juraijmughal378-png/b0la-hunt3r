package debugpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (vocabulary): docs/diagnostics
// surfaces outside the segment list evade the inventory —
// ReDoc and the Springfox swagger-resources mount are API
// documentation like swagger-ui, the Spring actuator
// configprops/loggers/mappings endpoints disclose runtime
// configuration like env, and Jolokia is a JMX diagnostics
// bridge. Exact segments only, as everywhere here.
func TestDebugpath20261229bDocsAndActuatorVocabulary(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/redoc", KindAPIDocs},
		{"/api/redoc.html", KindAPIDocs},
		{"/swagger-resources", KindSwagger},
		{"/actuator/configprops", KindActuator},
		{"/configprops", KindActuator},
		{"/loggers", KindActuator},
		{"/mappings", KindActuator},
		{"/jolokia/read", KindDiagnostics},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+tc.path, 200),
		})
		if len(entries) != 1 || entries[0].Kind != tc.kind ||
			entries[0].Verdict != VerdictServed {
			t.Errorf("%s: entries=%+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	// Positive control: a listed surface still detects.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/swagger-ui/index.html", 200),
	})
	if len(entries) != 1 || entries[0].Kind != KindSwagger {
		t.Errorf("control: entries=%+v, want swagger", entries)
	}
	// Near-misses stay ordinary traffic.
	for _, p := range []string{"/redocs", "/myredoc", "/configprops-guide", "/logger", "/mapping"} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+p, 200),
		}); len(got) != 0 {
			t.Errorf("control %s: entries=%+v, want none", p, got)
		}
	}
}
