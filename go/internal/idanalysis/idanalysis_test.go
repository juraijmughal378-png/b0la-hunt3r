package idanalysis

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Mirrors tests/test_idanalysis.py case for case.

func observe(omap *ownership.OwnershipMap, label, url, body string) {
	omap.Observe(models.Exchange{
		IdentityLabel: label,
		Method:        "GET",
		URL:           url,
		Status:        200,
		RequestBody:   "",
		ResponseBody:  body,
	})
}

func TestDenseIntegersAreSequentialAndPredictable(t *testing.T) {
	profile := ProfileFamily("GET /api/things/{id}", []string{"41", "42", "43", "44", "45"})
	if profile.Kind != "sequential" {
		t.Fatalf("kind = %q, want sequential", profile.Kind)
	}
	if !profile.Predictable {
		t.Fatal("predictable = false, want true")
	}
	if profile.MinID != "41" {
		t.Fatalf("min_id = %q, want 41", profile.MinID)
	}
	if profile.MaxID != "45" {
		t.Fatalf("max_id = %q, want 45", profile.MaxID)
	}
}

func TestSparseIntegersAreNumericNotSequential(t *testing.T) {
	profile := ProfileFamily("GET /api/things/{id}", []string{"3", "400", "9000"})
	if profile.Kind != "numeric" {
		t.Fatalf("kind = %q, want numeric", profile.Kind)
	}
	if profile.Predictable {
		t.Fatal("predictable = true, want false")
	}
}

func TestTooFewIntegersAreNotCalledSequential(t *testing.T) {
	profile := ProfileFamily("GET /api/things/{id}", []string{"7", "8"})
	if profile.Kind != "numeric" {
		t.Fatalf("kind = %q, want numeric", profile.Kind)
	}
	if profile.Predictable {
		t.Fatal("predictable = true, want false")
	}
}

func TestUUIDFamilyProfile(t *testing.T) {
	ids := []string{
		"209f5b8b-b06b-4434-8a64-2b7060612186",
		"3f6b2f90-1a2b-4c3d-9e8f-0123456789ab",
	}
	profile := ProfileFamily("GET /api/vehicles/{id}", ids)
	if profile.Kind != "uuid" {
		t.Fatalf("kind = %q, want uuid", profile.Kind)
	}
	if profile.Predictable {
		t.Fatal("predictable = true, want false")
	}
	if profile.EntropyBits <= 40 {
		t.Fatalf("entropy_bits = %v, want > 40", profile.EntropyBits)
	}
}

func TestLongHexIDsProfileAsHex(t *testing.T) {
	profile := ProfileFamily("GET /api/docs/{id}", []string{"507f1f77bcf86cd799439011"})
	if profile.Kind != "hex" {
		t.Fatalf("kind = %q, want hex", profile.Kind)
	}
}

func TestLongTokensProfileAsToken(t *testing.T) {
	profile := ProfileFamily("GET /api/posts/{id}", []string{"LWqdNCx7kjfWsDSHoqx2TJ"})
	if profile.Kind != "token" {
		t.Fatalf("kind = %q, want token", profile.Kind)
	}
	if profile.Predictable {
		t.Fatal("predictable = true, want false")
	}
}

func TestMixedFamilyWhenNoShapeDominates(t *testing.T) {
	profile := ProfileFamily("GET /api/x/{id}", []string{
		"12",
		"209f5b8b-b06b-4434-8a64-2b7060612186",
		"507f1f77bcf86cd799439011",
	})
	if profile.Kind != "mixed" {
		t.Fatalf("kind = %q, want mixed", profile.Kind)
	}
}

func TestProfileFamiliesReadsTheOwnershipMap(t *testing.T) {
	omap := ownership.NewOwnershipMap()
	things, _ := json.Marshal(map[string]any{
		"things": []any{
			map[string]any{"id": 1},
			map[string]any{"id": 2},
			map[string]any{"id": 3},
		},
	})
	observe(omap, "alice", "http://127.0.0.1:3000/api/things", string(things))
	widgets, _ := json.Marshal(map[string]any{
		"widgets": []any{
			map[string]any{"id": "209f5b8b-b06b-4434-8a64-2b7060612186"},
		},
	})
	observe(omap, "alice", "http://127.0.0.1:3000/api/widgets", string(widgets))
	profiles := map[string]models.IdFamilyProfile{}
	for _, p := range ProfileFamilies(omap) {
		profiles[p.Family] = p
	}
	if profiles["api/things"].Kind != "sequential" {
		t.Fatalf("api/things kind = %q, want sequential", profiles["api/things"].Kind)
	}
	if profiles["api/widgets"].Kind != "uuid" {
		t.Fatalf("api/widgets kind = %q, want uuid", profiles["api/widgets"].Kind)
	}
}
