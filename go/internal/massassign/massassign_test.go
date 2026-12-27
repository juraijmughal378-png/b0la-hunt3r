package massassign

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Mirrors tests/test_massassign.py case for case; the httptest
// server stands in for httpx's MockTransport.

var alice = models.Identity{
	Label:       "alice",
	AuthHeaders: map[string]string{"Authorization": "Bearer token-a"},
}

// apiHandler is a tiny in-memory API: GET returns the object
// wrapped in "data"; PUT binds only `bindable` fields (plus fields
// already present).
type apiHandler struct {
	store           map[string]any
	bindable        map[string]bool
	rejectPUT       bool
	coerceBoolToInt bool
}

func (h *apiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"data": h.store})
	case http.MethodPut:
		if h.rejectPUT {
			w.WriteHeader(422)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "validation failed"})
			return
		}
		body, _ := io.ReadAll(r.Body)
		var incoming map[string]any
		if err := json.Unmarshal(body, &incoming); err == nil {
			for key, value := range incoming {
				if h.bindable[key] || h.store[key] != nil {
					if h.coerceBoolToInt {
						if b, ok := value.(bool); ok {
							if b {
								value = 1
							} else {
								value = 0
							}
						}
					}
					h.store[key] = value
				}
			}
		}
		_ = json.NewEncoder(w).Encode(h.store)
	default:
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}
}

func newProber(t *testing.T, handler http.Handler) (*MassAssignProber, *recorder.Recorder, string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	return NewMassAssignProber(rec), rec, server.URL + "/api/users/7"
}

func updateExchange(url string) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice",
		Method:        "PUT",
		URL:           url,
		Status:        200,
		RequestBody:   `{"name": "Alice"}`,
	}
}

func TestStoredVerdictWhenServerBindsTheField(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	prober, rec, url := newProber(t, &apiHandler{store: store, bindable: map[string]bool{"role": true}})
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "stored" {
		t.Fatalf("results = %+v, want one stored verdict", results)
	}
	if results[0].UpdateStatus != 200 {
		t.Fatalf("update_status = %d, want 200", results[0].UpdateStatus)
	}
	// The probe traffic went through the recorder, under alice.
	methods := []string{}
	for _, e := range rec.Exchanges() {
		methods = append(methods, e.Method)
		if e.IdentityLabel != "alice" {
			t.Fatalf("exchange identity = %q, want alice", e.IdentityLabel)
		}
	}
	want := []string{"GET", "PUT", "GET"}
	if len(methods) != len(want) {
		t.Fatalf("methods = %v, want %v", methods, want)
	}
	for i := range want {
		if methods[i] != want[i] {
			t.Fatalf("methods = %v, want %v", methods, want)
		}
	}
}

func TestNotStoredWhenServerIgnoresTheField(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	prober, _, url := newProber(t, &apiHandler{store: store})
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "not_stored" {
		t.Fatalf("results = %+v, want one not_stored verdict", results)
	}
}

func TestRejectedWhenTheUpdateIsRefused(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	prober, _, url := newProber(t, &apiHandler{store: store, rejectPUT: true})
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "rejected" {
		t.Fatalf("results = %+v, want one rejected verdict", results)
	}
	if results[0].UpdateStatus != 422 {
		t.Fatalf("update_status = %d, want 422", results[0].UpdateStatus)
	}
}

func TestInconclusiveWhenBaselineAlreadyHoldsTheValue(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice", "verified": true}
	prober, rec, url := newProber(t, &apiHandler{store: store, bindable: map[string]bool{"verified": true}})
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "verified", PlantedValue: true}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "inconclusive" {
		t.Fatalf("results = %+v, want one inconclusive verdict", results)
	}
	// No injection was sent for an unverifiable probe: baseline GET only.
	methods := []string{}
	for _, e := range rec.Exchanges() {
		methods = append(methods, e.Method)
	}
	if len(methods) != 1 || methods[0] != "GET" {
		t.Fatalf("methods = %v, want [GET]", methods)
	}
}

func TestBoolPlantedValueDoesNotMatchIntOnReread(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	prober, _, url := newProber(t, &apiHandler{store: store, bindable: map[string]bool{"is_admin": true}, coerceBoolToInt: true})
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "is_admin", PlantedValue: true}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "not_stored" {
		t.Fatalf("results = %+v, want one not_stored verdict", results)
	}
}

func TestNumericPlantedValueMatchesFloatOnReread(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(store)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var incoming map[string]any
		if err := json.Unmarshal(body, &incoming); err == nil {
			if v, ok := incoming["balance"]; ok {
				// Store as a float, so the re-read carries 700042.0.
				if f, ok := v.(float64); ok {
					store["balance"] = json.Number(fmt.Sprintf("%.1f", f))
				}
			}
		}
		_ = json.NewEncoder(w).Encode(store)
	})
	prober, _, url := newProber(t, handler)
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "balance", PlantedValue: 700042}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "stored" {
		t.Fatalf("results = %+v, want one stored verdict", results)
	}
}

func TestDefaultProbesCoverStringBoolAndNumberFields(t *testing.T) {
	marker := NewRunMarker()
	if !strings.HasPrefix(marker, "b0la-") {
		t.Fatalf("marker = %q, want b0la- prefix", marker)
	}
	probes := DefaultProbes(marker)
	fields := map[string]bool{}
	byField := map[string]any{}
	for _, p := range probes {
		if fields[p.Field] {
			t.Fatalf("duplicate field %q", p.Field)
		}
		fields[p.Field] = true
		byField[p.Field] = p.PlantedValue
	}
	for _, want := range []string{"role", "is_admin", "balance"} {
		if !fields[want] {
			t.Fatalf("field %q missing from default probes", want)
		}
	}
	if byField["role"] != marker {
		t.Fatalf("role planted value = %v, want %q", byField["role"], marker)
	}
	if byField["is_admin"] != true {
		t.Fatalf("is_admin planted value = %v, want true", byField["is_admin"])
	}
	if _, ok := byField["balance"].(int); !ok {
		t.Fatalf("balance planted value = %T, want int", byField["balance"])
	}
}

func TestProbeResultsComeBackInProbeOrder(t *testing.T) {
	store := map[string]any{"id": 7, "name": "Alice"}
	prober, _, url := newProber(t, &apiHandler{store: store, bindable: map[string]bool{"role": true}})
	probes := []models.PropertyProbe{
		{Field: "plan", PlantedValue: "b0la-x"},
		{Field: "role", PlantedValue: "b0la-x"},
	}
	results, err := prober.Probe(updateExchange(url), url, probes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 2 || results[0].Field != "plan" || results[1].Field != "role" {
		t.Fatalf("results = %+v, want plan then role", results)
	}
	if results[0].Verdict != "not_stored" || results[1].Verdict != "stored" {
		t.Fatalf("verdicts = %q %q, want not_stored stored", results[0].Verdict, results[1].Verdict)
	}
}

func TestOtherIdentitysExchangeIsRefused(t *testing.T) {
	prober, _, url := newProber(t, &apiHandler{store: map[string]any{"id": 7}})
	bobsUpdate := models.Exchange{
		IdentityLabel: "bob", Method: "PUT", URL: url, Status: 200,
		RequestBody: `{"name": "Bob"}`,
	}
	if _, err := prober.Probe(bobsUpdate, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}}); err == nil {
		t.Fatal("expected an error for another identity's exchange")
	}
}

func TestNonUpdateMethodIsRefused(t *testing.T) {
	prober, _, url := newProber(t, &apiHandler{store: map[string]any{"id": 7}})
	getExchange := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: url, Status: 200,
	}
	if _, err := prober.Probe(getExchange, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}}); err == nil {
		t.Fatal("expected an error for a non-update method")
	}
}

func TestNonJSONUpdateBodyIsRefused(t *testing.T) {
	prober, _, url := newProber(t, &apiHandler{store: map[string]any{"id": 7}})
	bad := models.Exchange{
		IdentityLabel: "alice", Method: "POST", URL: url, Status: 200,
		RequestBody: "name=Alice",
	}
	if _, err := prober.Probe(bad, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}}); err == nil {
		t.Fatal("expected an error for a non-JSON update body")
	}
}

func TestFailedBaselineRereadIsRefused(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]any{})
	})
	prober, _, url := newProber(t, handler)
	if _, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}}); err == nil {
		t.Fatal("expected an error for a failed baseline re-read")
	}
}

func TestOutOfScopeRereadRaisesBeforeAnyTraffic(t *testing.T) {
	seen := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{})
	})
	prober, _, _ := newProber(t, handler)
	_, err := prober.Probe(updateExchange("http://127.0.0.1:3000/api/users/7"), "https://example.com/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}})
	// Review 2026-12-27: origin refusal precedes the
	// baseline re-read, so no credential leaves.
	if err == nil {
		t.Fatalf("expected refusal, got nil")
	}
	if seen != 0 {
		t.Fatalf("server saw %d requests, want 0", seen)
	}
}
