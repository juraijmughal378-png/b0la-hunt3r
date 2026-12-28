package massassign

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Review 2026-12-28 adversarial wave B: sequential
// probes contaminated each other — once is_admin bound,
// a later balance probe was judged from the escalated
// state and claimed stored for the unprivileged role.
func TestReview20261228StoredProbeContaminatesLater(t *testing.T) {
	store := map[string]any{"id": float64(1), "name": "alice"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(store)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var incoming map[string]any
		_ = json.Unmarshal(body, &incoming)
		for k, v := range incoming {
			// is_admin always binds; balance binds only
			// for an already-admin identity.
			if k == "balance" && store["is_admin"] != true {
				continue
			}
			store[k] = v
		}
		_ = json.NewEncoder(w).Encode(store)
	}))
	defer srv.Close()
	prober := NewMassAssignProber(recorder.NewRecorder(alice, scope.NewScope("127.0.0.1")))
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/profile", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/profile", []models.PropertyProbe{
		{Field: "is_admin", PlantedValue: true},
		{Field: "balance", PlantedValue: 700123},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Verdict != "stored" {
		t.Fatalf("results = %+v, want first stored", results)
	}
	if results[1].Verdict == "stored" {
		t.Fatalf("balance claimed stored from escalated state: %+v", results[1])
	}
}
