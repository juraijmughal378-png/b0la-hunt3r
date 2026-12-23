package massassign

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 Lane O adversarial review: sequential-probe
// baseline handling. A swapped-identity or failed re-read
// must never let a later probe claim a mirrored plant as
// its own storage.

// The re-read swaps to a different object after the first
// update and stays swapped. Adopting the swapped read as
// the new baseline used to poison the identity check, so
// the second probe reported "stored" against an object
// that was never the update target.
func TestLaneOIdentitySwapNeverAdoptedAsBaseline(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}}
	gets := 0
	api.getBody = func() any {
		gets++
		switch gets {
		case 1:
			return map[string]any{"data": map[string]any{"id": 7, "role": "user", "plan": "free"}}
		case 2:
			return map[string]any{"data": map[string]any{"id": 8, "role": "b0la-test", "plan": "free"}}
		default:
			return map[string]any{"data": map[string]any{"id": 8, "role": "b0la-test", "plan": "b0la-test"}}
		}
	}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "role", PlantedValue: "b0la-test"},
		{Field: "plan", PlantedValue: "b0la-test"},
	})
	for i, r := range results {
		if r.Verdict != "inconclusive" {
			t.Fatalf("result %d verdict = %q, want inconclusive (%+v)", i, r.Verdict, r)
		}
	}
	// The second probe must not even inject: its
	// verification channel points at the wrong object.
	if len(api.received) != 1 {
		t.Fatalf("updates sent = %d, want 1 (second probe withheld)", len(api.received))
	}
}

// The re-read after a successful update fails, but the
// server mirrored the plant onto the next probe's field.
// With the stale baseline the second probe claimed the
// mirror as its own "stored"; it must re-baseline first
// and find the value already there.
func TestLaneOFailedRereadMirrorNotClaimedByNextProbe(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"is_admin": true}}
	api.onUpdate = func(incoming map[string]any) {
		if v, ok := incoming["is_admin"]; ok {
			api.store["admin"] = v
		}
	}
	gets := 0
	api.getBody = func() any {
		gets++
		if gets == 2 {
			return []any{"broken"} // non-object: re-read error
		}
		return map[string]any{"data": api.store}
	}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "is_admin", PlantedValue: true},
		{Field: "admin", PlantedValue: true},
	})
	if results[0].Verdict != "inconclusive" {
		t.Fatalf("first verdict = %+v, want inconclusive", results[0])
	}
	if results[1].Verdict == "stored" {
		t.Fatalf("mirrored value claimed stored by second probe: %+v", results[1])
	}
	if results[1].Verdict != "inconclusive" {
		t.Fatalf("second verdict = %+v, want inconclusive (already at refreshed baseline)", results[1])
	}
}

// Same mirror, but the first update is refused (422) after
// partially storing, and the baseline-refresh re-read
// fails. The next probe must still re-baseline.
func TestLaneORejectedUpdateFailedRefreshMirrorNotClaimed(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"is_admin": true}, updateCode: 422}
	api.onUpdate = func(incoming map[string]any) {
		if v, ok := incoming["is_admin"]; ok {
			api.store["admin"] = v
		}
	}
	gets := 0
	api.getBody = func() any {
		gets++
		if gets == 2 {
			api.updateCode = 0
			return []any{"broken"}
		}
		return map[string]any{"data": api.store}
	}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "is_admin", PlantedValue: true},
		{Field: "admin", PlantedValue: true},
	})
	if results[0].Verdict != "rejected" {
		t.Fatalf("first verdict = %+v, want rejected", results[0])
	}
	if results[1].Verdict == "stored" {
		t.Fatalf("mirrored value claimed stored by second probe: %+v", results[1])
	}
}

// A redirect answer with the plant absent is not proof the
// field was ignored: an auth redirect means the update
// never applied. Absence after 3xx is inconclusive, while
// presence still proves storage and a plain 2xx absence
// stays not_stored.
func TestLaneORedirectAbsenceInconclusivePresenceStored(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, updateCode: 302}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "role", PlantedValue: "b0la-test"},
	})
	if results[0].Verdict != "inconclusive" {
		t.Fatalf("302 absent verdict = %+v, want inconclusive", results[0])
	}

	api = &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}, updateCode: 302}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "role", PlantedValue: "b0la-test"},
	})
	if results[0].Verdict != "stored" {
		t.Fatalf("302 stored verdict = %+v, want stored", results[0])
	}

	api = &hardeningAPI{store: map[string]any{"id": 7}}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "role", PlantedValue: "b0la-test"},
	})
	if results[0].Verdict != "not_stored" {
		t.Fatalf("200 absent verdict = %+v, want not_stored", results[0])
	}
}

// Homoglyph/accent spellings of a legitimate-body field are
// the same writable property: a probe for "role" must not
// inject when the legitimate body already writes "rôle"
// or a Cyrillic-capital spelling.
func TestLaneOLegitBodyHomoglyphSpellings(t *testing.T) {
	for _, legitKey := range []string{"rôle", "RОLE", "ｒｏｌｅ"} {
		api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
		prober, url := hardeningProber(t, api)
		update := updateExchange(url)
		update.RequestBody = `{"` + legitKey + `": "user"}`
		results, err := prober.Probe(update, url, []models.PropertyProbe{
			{Field: "role", PlantedValue: "b0la-test"},
		})
		if err != nil {
			t.Fatalf("legit key %q: Probe error: %v", legitKey, err)
		}
		if results[0].Verdict != "inconclusive" || len(api.received) != 0 {
			t.Fatalf("legit key %q: verdict = %+v updates=%d, want inconclusive, no injection",
				legitKey, results[0], len(api.received))
		}
	}
}
