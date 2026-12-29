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

// 2026-12-29 lane B: Probe validated identity, method and origin
// but never the carriers inside the two URLs or the recorded
// body, so a re-read URL naming a destructive action or a
// GraphQL mutation (or an update URL/body carrying a method
// tunnel) was sent as-is — the
// "verification" GET could itself delete the object, and the
// probe update could act as DELETE instead of the recorded PUT.
func TestLaneB20261229ProbeCarriersRefusedBeforeTraffic(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"id":1,"name":"a"}`)
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	rec := recorder.NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + fake},
	}, nil)
	prober := NewMassAssignProber(rec)
	probes := []models.PropertyProbe{{Field: "is_admin", PlantedValue: true}}
	cases := []struct {
		name   string
		update models.Exchange
		reread string
	}{
		{"reread destructive action",
			models.Exchange{IdentityLabel: "alice", Method: "PUT",
				URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a"}`},
			srv.URL + "/api/users/1/delete"},
		{"reread tunnel",
			models.Exchange{IdentityLabel: "alice", Method: "PUT",
				URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a"}`},
			srv.URL + "/api/users/1?method_override=DELETE"},
		{"update tunnel",
			models.Exchange{IdentityLabel: "alice", Method: "PUT",
				URL: srv.URL + "/api/users/1?_method=DELETE", RequestBody: `{"name":"a"}`},
			srv.URL + "/api/users/1"},
		{"update body tunnel",
			models.Exchange{IdentityLabel: "alice", Method: "PUT",
				URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a","_method":"DELETE"}`},
			srv.URL + "/api/users/1"},
		{"reread GraphQL mutation carrier",
			models.Exchange{IdentityLabel: "alice", Method: "PUT",
				URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a"}`},
			srv.URL + "/graphql?query=mutation%7BdeleteUser%7D"},
	}
	for _, tc := range cases {
		if _, err := prober.Probe(tc.update, tc.reread, probes); err == nil {
			t.Errorf("%s: probe ran, want refusal before traffic", tc.name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("carrier probes sent %d requests, want 0", hits.Load())
	}
	// Positive control: the ordinary probe still runs end to end.
	results, err := prober.Probe(models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/1", RequestBody: `{"name":"a"}`,
	}, srv.URL+"/api/users/1", probes)
	if err != nil {
		t.Fatalf("benign probe refused: %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "not_stored" {
		t.Fatalf("benign probe results = %+v, want one not_stored", results)
	}
}
