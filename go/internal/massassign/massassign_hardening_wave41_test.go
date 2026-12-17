package massassign

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41: cross-origin traffic ordering, numeric marker
// uniqueness, probe-field spelling normalisation, 5xx and
// sequential-baseline handling, ValuesEqual boundaries.

func TestWave41CrossOriginRefusedBeforeUpdateTraffic(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	prober, updateURL := hardeningProber(t, api)
	otherUpdates := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			otherUpdates++
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "role": "user"})
	}))
	t.Cleanup(other.Close)
	_, err := prober.Probe(updateExchange(updateURL), other.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err == nil {
		t.Fatalf("cross-origin re-read was not refused")
	}
	// No update traffic may reach either origin. (The
	// baseline GET still runs first so an out-of-scope
	// re-read raises *OutOfScopeError — pinned behaviour;
	// the Recorder exposes no scope pre-check.)
	if otherUpdates != 0 || len(api.received) != 0 {
		t.Fatalf("update traffic sent before cross-origin refusal: other=%d update=%d",
			otherUpdates, len(api.received))
	}
	for _, pair := range [][2]string{
		{"https://app.example.test/api/users/7", "https://app.example.test:443/api/users/7"},
		{"http://app.example.test/api/users/7", "http://app.example.test.:80/api/users/7"},
		{"https://APP.example.test/api/users/7", "https://app.example.test/api/users/7"},
	} {
		if !sameOrigin(pair[0], pair[1]) {
			t.Errorf("sameOrigin(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{
		{"https://app.example.test:8443/api/users/7", "https://app.example.test/api/users/7"},
		{"https://app.example.test/api/users/7", "http://app.example.test/api/users/7"},
	} {
		if sameOrigin(pair[0], pair[1]) {
			t.Errorf("sameOrigin(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}

func TestWave41DefaultProbesNumericMarkerUniqueness(t *testing.T) {
	numberOf := func(marker string) any {
		for _, p := range DefaultProbes(marker) {
			if p.Field == "balance" {
				return p.PlantedValue
			}
		}
		return nil
	}
	seen := map[any]string{}
	for _, marker := range []string{
		"b0la-ffffffffffffffff", "b0la-8000000000000000",
		"b0la-9f3ac21e77b04d2a", "b0la-0123456789abcdef",
	} {
		n := numberOf(marker)
		if prev, dup := seen[n]; dup {
			t.Errorf("markers %s and %s plant the same number %v", prev, marker, n)
		}
		seen[n] = marker
	}
}

func TestWave41ProbeFieldSpellingNormalisation(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: " role ", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "stored" || results[0].Field != "role" {
		t.Fatalf("padded field result = %+v", results[0])
	}
	api = &hardeningAPI{store: map[string]any{"id": 7, "role": "user"},
		bindable: map[string]bool{"role": true, "Role": true}}
	prober, url = hardeningProber(t, api)
	update := updateExchange(url)
	update.RequestBody = `{"name":"Alice","Role":"user"}`
	results, err := prober.Probe(update, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if results[0].Verdict == "stored" || len(api.received) != 0 {
		t.Fatalf("case-variant legit field probed: %+v received=%v", results[0], api.received)
	}
	api = &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	api.getBody = func() any {
		return map[string]any{"data": map[string]any{"id": 7, "Role": api.store["role"]}}
	}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "stored" {
		t.Fatalf("case-variant re-read verdict = %+v", results[0])
	}
	api = &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true, "Role": true}}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "role", PlantedValue: "b0la-test"},
		{Field: "Role", PlantedValue: "b0la-test"},
	})
	stored := 0
	for _, r := range results {
		if r.Verdict == "stored" {
			stored++
		}
	}
	if stored != 1 || len(api.received) != 1 {
		t.Fatalf("case-variant duplicates: stored=%d received=%d results=%+v",
			stored, len(api.received), results)
	}
}

func TestWave41Update5xxAndSequentialBaseline(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true},
		updateCode: 500}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "inconclusive" {
		t.Fatalf("5xx update verdict = %+v, want inconclusive", results[0])
	}
	api = &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"is_admin": true}}
	api.onUpdate = func(incoming map[string]any) {
		if v, ok := incoming["is_admin"]; ok {
			api.store["admin"] = v
		}
	}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "is_admin", PlantedValue: true},
		{Field: "admin", PlantedValue: true},
	})
	if results[0].Verdict != "stored" {
		t.Fatalf("first probe verdict = %+v, want stored", results[0])
	}
	if results[1].Verdict == "stored" {
		t.Fatalf("mirrored value claimed stored by second probe: %+v", results[1])
	}
}

func TestWave41ValuesEqualBoundaries(t *testing.T) {
	if !ValuesEqual(json.Number("7e5"), 700000) {
		t.Error("exponent-form number must equal its integer value")
	}
	if !ValuesEqual(json.Number("-0"), 0) {
		t.Error("-0 must equal 0")
	}
	if ValuesEqual(json.Number("1e400"), json.Number("2e400")) {
		t.Error("distinct huge exponents equated")
	}
	if !ValuesEqual([]any{1, "admin"}, []any{json.Number("1"), "admin"}) {
		t.Error("composite numeric elements must compare numerically")
	}
	if ValuesEqual([]any{true}, []any{1}) {
		t.Error("composite bool/int must not equate")
	}
	if ValuesEqual(map[string]any{"a": 1}, map[string]any{"a": 2}) {
		t.Error("distinct maps equated")
	}
	if !ValuesEqual(map[string]any{"a": 1}, map[string]any{"a": json.Number("1")}) {
		t.Error("map numeric values must compare numerically")
	}
	api := &hardeningAPI{store: map[string]any{"id": 7, "role": strings.Repeat("x", 100000)}}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "not_stored" || len(results[0].Detail) > 200 {
		t.Fatalf("huge found value result = verdict %q detail len %d",
			results[0].Verdict, len(results[0].Detail))
	}
}
