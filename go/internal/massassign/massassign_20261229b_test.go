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

// 2026-12-29 lane W (second pass): the probe carrier gate
// judged the update/re-read URLs as spelled, but the recorder
// followed redirects unchecked for shape — a re-read (or
// update) answering 302 to a destructive-action path executed
// that write as this identity. The prober now installs the
// write-shape redirect guard on its recorder.
func TestLaneW20261229ProbeRedirectToWriteNotFollowed(t *testing.T) {
	var deleteHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/delete"):
			deleteHits.Add(1)
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/api/users/1" && r.Method == http.MethodGet:
			fmt.Fprint(w, `{"id":1,"name":"a"}`)
		case r.URL.Path == "/api/users/1":
			// The update bounces to the destructive path.
			http.Redirect(w, r, "/api/users/1/delete", http.StatusFound)
		case r.URL.Path == "/bounce":
			http.Redirect(w, r, "/api/users/1/delete", http.StatusFound)
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	defer srv.Close()
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	rec := recorder.NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + fake},
	}, nil)
	prober := NewMassAssignProber(rec)
	probes := []models.PropertyProbe{{Field: "is_admin", PlantedValue: true}}
	update := models.Exchange{IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a"}`}

	// Re-read bounce: baseline cannot be read, probe refuses,
	// and the destructive target is never requested.
	if _, err := prober.Probe(update, srv.URL+"/bounce", probes); err == nil {
		t.Error("re-read bounce probe ran, want refusal")
	}
	// Update bounce: the 302 is recorded, not followed into
	// the delete; the probe verdict stays inconclusive.
	results, err := prober.Probe(update, srv.URL+"/api/users/1", probes)
	if err != nil {
		t.Fatalf("update bounce probe: %v", err)
	}
	if len(results) != 1 || results[0].Verdict == "stored" {
		t.Fatalf("update bounce results = %+v, want one non-stored", results)
	}
	if deleteHits.Load() != 0 {
		t.Fatalf("destructive redirect target received %d requests, want 0", deleteHits.Load())
	}
}
