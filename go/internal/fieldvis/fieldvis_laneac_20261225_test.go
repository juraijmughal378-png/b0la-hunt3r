package fieldvis

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AC 2026-12-25: field sets from different origins are
// different surfaces; merging them fabricates field_set_differs
// (and misattributes sensitive fields). Hand-built Detail must
// scrub secret-shaped values like every sibling inventory.
func TestLaneACOriginSeparation(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.lab/api/profile", 200, `{"id":1,"name":"a"}`),
		ex("alice", "GET", "https://b.lab/api/profile", 200, `{"id":1}`),
		ex("alice", "GET", "https://A.lab.:443/api/profile", 200, `{"id":1,"name":"a"}`),
	})
	if len(templates) != 2 {
		t.Fatalf("templates = %d %+v, want 2 origins", len(templates), templates)
	}
	for _, tm := range templates {
		if tm.Verdict != VerdictUniform {
			t.Fatalf("cross-origin merge fabricated verdict: %+v", tm)
		}
	}
}

func TestLaneACDetailScrubsSecretsAndEvidence(t *testing.T) {
	canary := "sk-" + "live-CANARYVALUE123456"
	d := Template{
		Method: canary, Template: "/api/" + canary, Verdict: VerdictSensitive,
		SensitiveFields: []string{"password=" + canary, canary},
	}.Detail()
	if strings.Contains(d, "CANARYVALUE") {
		t.Fatalf("hand-built Detail leaked secret shape: %q", d)
	}
	d = Template{Method: "GET", Template: "/api/p", Verdict: VerdictDiffers,
		Identities: []string{"alice@example.test", "alice@example.test"}}.Detail()
	if strings.Contains(d, "alice@example.test") || strings.Contains(d, "different field sets to different identities") {
		t.Fatalf("differs Detail leaked identity or asserted without 2 identities: %q", d)
	}
	empty := Template{Method: "GET", Template: "/api/p", Verdict: VerdictSensitive}.Detail()
	if strings.Contains(empty, "served sensitive-named field(s)  ") {
		t.Fatalf("evidence-free sensitive Detail asserts exposure: %q", empty)
	}
	unknown := Template{Method: "GET", Template: "/api/p", Verdict: "made_up"}.Detail()
	if strings.Contains(unknown, "same fields to every identity") {
		t.Fatalf("unknown verdict misreported as uniform: %q", unknown)
	}
}
