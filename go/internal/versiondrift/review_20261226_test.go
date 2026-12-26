package versiondrift

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised version/identity/method
// spellings, label leakage, hand-built Detail claims.

func TestReviewDisguisedVersionAndIdentity(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/𝐯𝟐/users/4", 403),
		ex("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "http://lab/api/v1/users/4", 200),
		ex("whsec_abc123secret", "GET", "http://lab/api/v1/users/5", 200),
		ex("alice@localhost", "GET", "http://lab/api/v1/users/6", 200),
		ex("password=hunter2secret", "GET", "http://lab/api/v1/users/7", 200),
	})
	if len(families) != 1 || families[0].Verdict != VerdictAsymmetry {
		t.Fatalf("families=%+v, want one asymmetry", families)
	}
	joined := families[0].Detail()
	for _, v := range families[0].Variants {
		joined += "|" + v.Name + "|" + strings.Join(v.Identities, ",") + "|" + strings.Join(v.Methods, ",")
	}
	for _, leak := range []string{"whsec_", "alice@localhost", "hunter2secret", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"} {
		if strings.Contains(joined, leak) {
			t.Errorf("leak %q in %s", leak, joined)
		}
	}
	// alice appears once per variant, not split by spelling.
	for _, v := range families[0].Variants {
		n := 0
		for _, id := range v.Identities {
			if id == "alice" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("variant %s identities=%v", v.Name, v.Identities)
		}
	}
	// Small-cap legacy is the legacy variant.
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/ʟᴇɢᴀᴄʏ/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
	})
	if len(families) != 1 || families[0].Verdict != VerdictAsymmetry {
		t.Errorf("smallcap legacy: %+v", families)
	}
	// Positive control: uniform family stays uniform.
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 200),
	})
	if len(families) != 1 || families[0].Verdict != VerdictUniform {
		t.Errorf("control: %+v", families)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	f := Family{Template: "/whsec_abc123secret/users", Verdict: VerdictAsymmetry,
		Variants: []Variant{
			{Name: "v1", Hits: 1, Successes: 1},
			{Name: "v1", Hits: 1, Successes: 1},
		}}
	d := f.Detail()
	if strings.Contains(d, "whsec_") || strings.Contains(d, "refuse while") ||
		strings.Contains(d, "bypass shape") {
		t.Errorf("fabricated Detail: %s", d)
	}
	if strings.Count(d, "v1") != 1 {
		t.Errorf("duplicate variant in Detail: %s", d)
	}
	// Positive control: real asymmetry still claims.
	f = Family{Template: "/users", Verdict: VerdictAsymmetry, Variants: []Variant{
		{Name: "v1", Hits: 1, Successes: 1},
		{Name: "v2", Hits: 1, Refusals: 1},
	}}
	if d = f.Detail(); !strings.Contains(d, "bypass shape") {
		t.Errorf("control Detail: %s", d)
	}
}
