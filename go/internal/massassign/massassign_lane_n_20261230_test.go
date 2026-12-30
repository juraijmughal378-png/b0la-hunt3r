package massassign

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// 2026-12-30 lane N: Probe refuses a method tunnel in the
// recorded update body, but the probe field itself could be
// the tunnel — {"_method":"DELETE"} injected into the update
// turns the recorded PUT into a DELETE on frameworks that
// honour the override, so verification becomes destruction
// and the verdict is judged against the wrong verb.
func TestLaneN20261230TunnelProbeFieldNotSent(t *testing.T) {
	var writes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"id":1,"name":"a","method":"card"}`)
			return
		}
		writes.Add(1)
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	fake := strings.Join([]string{"fake", "value", "30"}, "-")
	rec := recorder.NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + fake},
	}, nil)
	prober := NewMassAssignProber(rec)
	update := models.Exchange{IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a"}`}

	results, err := prober.Probe(update, srv.URL+"/api/users/1",
		[]models.PropertyProbe{
			{Field: "_method", PlantedValue: "DELETE"},
			{Field: "method_override", PlantedValue: "DELETE"},
		})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Verdict != "inconclusive" || r.UpdateStatus != 0 {
			t.Errorf("tunnel probe %s verdict=%q status=%d, want inconclusive unsent",
				r.Field, r.Verdict, r.UpdateStatus)
		}
	}
	if writes.Load() != 0 {
		t.Fatalf("tunnel probes sent %d writes, want 0", writes.Load())
	}
	// Positive controls: an ordinary privileged-field probe and
	// a plain "method" property probe still run end to end.
	results, err = prober.Probe(update, srv.URL+"/api/users/1",
		[]models.PropertyProbe{
			{Field: "is_admin", PlantedValue: true},
			{Field: "method", PlantedValue: "b0la-test"},
		})
	if err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 2 {
		t.Fatalf("positive-control probes sent %d writes, want 2", writes.Load())
	}
	for _, r := range results {
		if r.Verdict == "inconclusive" && r.UpdateStatus == 0 {
			t.Errorf("positive-control probe %s was not sent: %q", r.Field, r.Detail)
		}
	}
}
