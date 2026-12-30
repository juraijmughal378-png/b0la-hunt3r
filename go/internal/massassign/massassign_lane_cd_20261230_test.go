package massassign

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane CD wave11 second pass 2026-12-30: normalizeField
// dropped only an enumerated subset of Unicode format
// (Cf) characters (U+200B-200F, U+202A-202E, U+2060-2064,
// U+00AD, U+FEFF). The rest of Cf — bidi isolates
// U+2066-2069, U+0600, U+070F, tag characters
// U+E0020-E007F, interlinear annotation U+FFF9-FFFB —
// survived, so a probe field spelled with one dodged the
// legitimate-body and duplicate guards and never matched
// the plain re-read key. Scope and sessionvalues already
// judge the whole Cf category; massassign was the outlier.
func TestLaneCD20261230AllFormatCharsFoldField(t *testing.T) {
	disguised := []string{
		"ro\u2066le",     // left-to-right isolate
		"ro\u2069le",     // pop directional isolate
		"ro\u0600le",     // Arabic number sign
		"ro\u070fle",     // Syriac abbreviation mark
		"ro\U000e006cle", // tag small letter l
		"ro\ufff9le",     // interlinear annotation anchor
		"ro\u061cle",     // Arabic letter mark
		"ro\u180ele",     // Mongolian vowel separator
		"ro\u2065le",     // unassigned, in the format block
		"ro\u0085le",     // C1 control (NEL)
	}
	for _, field := range disguised {
		if got := normalizeField(field); got != "role" {
			t.Errorf("normalizeField(%q) = %q, want %q", field, got, "role")
		}
		if !sameField(field, "role") {
			t.Errorf("sameField(%q, role) = false, want true", field)
		}
	}
	// End to end: a disguised spelling of a field already in
	// the legitimate body must not be sent.
	api := &hardeningAPI{store: map[string]any{"id": 7},
		bindable: map[string]bool{"role": true}}
	prober, url := hardeningProber(t, api)
	update := updateExchange(url)
	update.RequestBody = `{"name":"Alice","role":"user"}`
	results, err := prober.Probe(update, url,
		[]models.PropertyProbe{{Field: "ro\u2066le", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if results[0].Verdict == "stored" || len(api.received) != 0 {
		t.Fatalf("Cf-disguised legit field probed: %+v received=%v",
			results[0], api.received)
	}
	// Positive control: the same disguised spelling against a
	// body without role is sent as the plain field and stored,
	// and a plain-spelling twin is a duplicate, not a second
	// injection.
	api = &hardeningAPI{store: map[string]any{"id": 7},
		bindable: map[string]bool{"role": true}}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "ro\u2066le", PlantedValue: "b0la-test"},
		{Field: "role", PlantedValue: "b0la-test"},
	})
	if results[0].Verdict != "stored" || results[0].Field != "role" {
		t.Fatalf("Cf-disguised field result = %+v, want stored role", results[0])
	}
	if len(api.received) != 1 {
		t.Fatalf("spelling-variant duplicates sent %d injections, want 1",
			len(api.received))
	}
}
