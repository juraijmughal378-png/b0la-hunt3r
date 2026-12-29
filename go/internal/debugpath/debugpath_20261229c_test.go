package debugpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (vocabulary): the remaining Spring
// actuator disclosure endpoints — httptrace, auditevents,
// scheduledtasks — and its prometheus metrics mount evade
// the inventory under their own names, exactly as
// configprops/loggers/mappings did before the second pass.
func TestDebugpath20261229cActuatorVocabulary(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/actuator/httptrace", KindActuator},
		{"/httptrace", KindActuator},
		{"/auditevents", KindActuator},
		{"/scheduledtasks", KindActuator},
		{"/actuator/prometheus", KindActuator}, // first debug segment names the kind
		{"/prometheus", KindMetrics},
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
		ex("alice", "GET", "https://api.example.test/actuator/env", 200),
	})
	if len(entries) != 1 || entries[0].Kind != KindActuator {
		t.Errorf("control: entries=%+v, want actuator", entries)
	}
	// Near-misses stay ordinary traffic.
	for _, p := range []string{"/httptraces", "/prometheus-guide", "/scheduledtask", "/audit-events"} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+p, 200),
		}); len(got) != 0 {
			t.Errorf("control %s: entries=%+v, want none", p, got)
		}
	}
}
