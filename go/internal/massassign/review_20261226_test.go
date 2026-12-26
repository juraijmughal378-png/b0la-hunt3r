package massassign

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-6 review (2026-12-26): math-bold / circled / small-cap /
// combining-mark spellings of a property dodged the duplicate and
// legitimate-body guards that fullwidth/homoglyph spellings hit.
func TestReviewDisguisedFieldSpellingsFold(t *testing.T) {
	for _, disguised := range []string{
		"𝐫𝐨𝐥𝐞", "ⓡⓞⓛⓔ", "ʀᴏʟᴇ", "ro\u0301le", "ｒｏｌｅ",
	} {
		if !sameField(disguised, "role") {
			t.Errorf("sameField(%q, role) = false, want true", disguised)
		}
	}
	if sameField("roles", "role") || sameField("rule", "role") {
		t.Error("distinct fields folded together")
	}
}

// A skipped oversize probe echoed its field verbatim into the
// result; a secret-shaped oversize field leaked whole.
func TestReviewOversizeProbeFieldNotEchoed(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	prober, _, url := newProber(t, &apiHandler{store: store})
	secret := "whsec_" + strings.Repeat("x", 200)
	results, err := prober.Probe(updateExchange(url), url,
		[]models.PropertyProbe{{Field: secret, PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "inconclusive" {
		t.Fatalf("results = %+v", results)
	}
	if strings.Contains(results[0].Field, "whsec_") ||
		len([]rune(results[0].Field)) > 128 {
		t.Fatalf("skipped field echoed: %q", results[0].Field)
	}
	// Positive control: a normal probe still reports its field.
	results, err = prober.Probe(updateExchange(url), url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil || len(results) != 1 || results[0].Field != "role" {
		t.Fatalf("control results = %+v err=%v", results, err)
	}
}
