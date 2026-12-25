package tenantid

import (
	"strings"
	"testing"
)

// Lane AC 2026-12-25: Detail printed the raw hand-built Field
// whenever any dotted/bracket segment qualified as a tenant
// field, so a secret glued beside tenant_id printed verbatim.
func TestLaneACDetailCanonicalFieldOnly(t *testing.T) {
	canary := "sk-" + "live-CANARYVALUE123456"
	for _, field := range []string{
		canary + "[tenant_id]",
		"tenant_id." + canary,
		"filter." + canary + ".tenant_id",
	} {
		d := Entry{Template: "/api/p", Field: field, Location: LocationQuery,
			MaxDistinct: 2, Verdict: VerdictVaries}.Detail()
		if strings.Contains(d, "CANARYVALUE") {
			t.Fatalf("Detail leaked glued secret via field %q: %q", field, d)
		}
		if !strings.Contains(d, "tenant_id") {
			t.Fatalf("Detail lost the canonical field for %q: %q", field, d)
		}
	}
	// Evidence guard: varies with <2 distinct values, and an
	// unknown verdict, must not assert their sentences.
	d := Entry{Template: "/api/p", Field: "tenant_id", Location: LocationQuery,
		MaxDistinct: 1, Verdict: VerdictVaries}.Detail()
	if strings.Contains(d, "sent 1 distinct values") {
		t.Fatalf("varies Detail asserted without evidence: %q", d)
	}
	d = Entry{Template: "/api/p", Field: "tenant_id", Location: LocationQuery,
		Verdict: "made_up"}.Detail()
	if strings.Contains(d, "each identity sent a single value") {
		t.Fatalf("unknown verdict misreported as client-supplied: %q", d)
	}
}
