package exposure

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c (wave AO, third pass): the
// patternProperties sentinel child path was numbered by
// the pattern's index within its own schema node, so two
// patternProperties blocks at the same path — one per
// allOf branch — both numbered their first pattern 0 and
// shared the sentinel "\x00pattern0". Their sub-schemas
// then unioned under one child path: a key matching only
// the ^x- pattern inherited the ^y- pattern's declared
// subfields, hiding undeclared fields from the scan.
func TestReview20261228cPatternSentinelsDoNotCollideAcrossBranches(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"allOf": []any{
			map[string]any{
				"type": "object",
				"patternProperties": map[string]any{
					"^x-": hardeningObjectSchema(map[string]any{
						"trace": map[string]any{"type": "string"},
					}),
				},
			},
			map[string]any{
				"type": "object",
				"patternProperties": map[string]any{
					"^y-": hardeningObjectSchema(map[string]any{
						"role": map[string]any{"type": "string"},
					}),
				},
			},
		},
	}
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/things", 200,
			`{"x-meta":{"trace":"abc","role":"admin"},`+
				`"y-meta":{"trace":"abc","role":"user"},`+
				`"z-meta":{"trace":"abc"}}`),
	}, hardeningSpec("/api/things", schema))

	// Cross-pattern subfields are undeclared: role is only
	// declared under ^y- keys, trace only under ^x- keys.
	for _, path := range []string{"x-meta.role", "y-meta.trace", "z-meta", "z-meta.trace"} {
		if laneoFinding(report, path, "undeclared_field") == nil {
			t.Errorf("%s not reported undeclared_field: %+v", path, report.Findings)
		}
	}
	// Positive controls: each pattern's own subfield under
	// a matching key stays declared and quiet.
	for _, path := range []string{"x-meta", "x-meta.trace", "y-meta", "y-meta.role"} {
		if laneoFinding(report, path, "undeclared_field") != nil {
			t.Errorf("%s reported undeclared_field, want declared: %+v", path, report.Findings)
		}
	}
}
