package massassign

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Lane L 2026-12-31: a custom probe field naming a credential
// carrier, the object's own identity, a prototype-pollution
// key, a nested binder path or a tunnel spelling was injected
// verbatim — changing the test account's password/session or
// primary key is not a mass-assignment verdict.
func TestLaneL20261231DangerousProbeFieldsNotSent(t *testing.T) {
	var updates atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"id":7,"name":"alice"}`)
			return
		}
		updates.Add(1)
		fmt.Fprint(w, `{"id":7,"name":"alice","role":"planted-role"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	fields := []string{
		"password", "api_key", "access_token", "session_id",
		"csrf_token", "id", "_id", "uuid", "__proto__",
		"user.role", "role[]", "httpMethodOverride",
		"method-override", "__method_override",
	}
	probes := make([]models.PropertyProbe, 0, len(fields)+1)
	for _, field := range fields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: "planted-value"})
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7", probes)
	if err != nil {
		t.Fatal(err)
	}
	if got := updates.Load(); got != 0 {
		t.Errorf("dangerous probe fields sent %d updates", got)
	}
	for i, result := range results {
		if result.Verdict != "inconclusive" {
			t.Errorf("field %s verdict = %q, want inconclusive", fields[i], result.Verdict)
		}
	}
	// Positive control: an ordinary privileged field still probes.
	results, err = prober.Probe(update, srv.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}})
	if err != nil {
		t.Fatal(err)
	}
	if updates.Load() != 1 || len(results) != 1 || results[0].Verdict != "not_stored" {
		t.Errorf("ordinary probe: updates=%d results=%+v", updates.Load(), results)
	}
}

// Lane L: the probe update's redirect hop to a credential
// carrier was followed, so the other credential — not this
// identity — answered under this identity's label.
func TestLaneL20261231ProbeRedirectToCredentialCarrierNotFollowed(t *testing.T) {
	var carrierHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/carrier":
			carrierHits.Add(1)
			fmt.Fprint(w, `{"id":7,"role":"planted-role"}`)
		case r.Method == http.MethodGet:
			fmt.Fprint(w, `{"id":7,"name":"alice"}`)
		default:
			http.Redirect(w, r, "/carrier?api_key=other-material", http.StatusFound)
		}
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}})
	if err != nil {
		t.Fatal(err)
	}
	if carrierHits.Load() != 0 {
		t.Errorf("credential-carrier hop received %d requests", carrierHits.Load())
	}
	if len(results) != 1 || results[0].Verdict != "inconclusive" {
		t.Errorf("results = %+v, want inconclusive", results)
	}
}

// Lane L wave 2: a planted object value carrying prototype
// or credential keys is the same dangerous write nested.
func TestLaneL20261231DangerousPlantedValueNotSent(t *testing.T) {
	var updates atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			updates.Add(1)
		}
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7", []models.PropertyProbe{
		{Field: "role", PlantedValue: map[string]any{"__proto__": map[string]any{"admin": true}}},
		{Field: "plan", PlantedValue: map[string]any{"password": "planted-pass"}},
		{Field: "tier", PlantedValue: []any{map[string]any{"api_key": "planted-key"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updates.Load() != 0 {
		t.Errorf("dangerous planted values sent %d updates", updates.Load())
	}
	for _, result := range results {
		if result.Verdict != "inconclusive" {
			t.Errorf("field %s verdict = %q", result.Field, result.Verdict)
		}
	}
}

// Lane L wave 4: a re-read URL naming impersonation would
// make verification itself switch principal.
func TestLaneL20261231ImpersonationRereadRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	_, err := prober.Probe(update, srv.URL+"/api/users/7?op=switch-user",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}})
	if err == nil {
		t.Error("impersonation re-read accepted")
	}
	if hits.Load() != 0 {
		t.Errorf("impersonation re-read sent %d requests", hits.Load())
	}
	// Positive control: ordinary re-read still probes.
	if _, err := prober.Probe(update, srv.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}}); err != nil {
		t.Fatal(err)
	}
}

// Lane L wave 6: percent-encoded dispatch parameter name
// in the re-read URL.
func TestLaneL20261231EncodedDispatchRereadRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	if _, err := prober.Probe(update, srv.URL+"/api/users/7?act%69on=switch-user",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}}); err == nil {
		t.Error("encoded dispatch re-read accepted")
	}
	if hits.Load() != 0 {
		t.Errorf("encoded dispatch re-read sent %d requests", hits.Load())
	}
}

// Lane L wave 7: impersonation dispatch in the update URL
// itself, and bracket dispatch spelling in the re-read.
func TestLaneL20261231ImpersonationUpdateRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7?op=switch-user", RequestBody: `{"name":"alice"}`,
	}
	if _, err := prober.Probe(update, srv.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}}); err == nil {
		t.Error("impersonation update accepted")
	}
	update.URL = srv.URL + "/api/users/7"
	if _, err := prober.Probe(update, srv.URL+"/api/users/7?action[]=switch-user",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}}); err == nil {
		t.Error("bracket dispatch re-read accepted")
	}
	if hits.Load() != 0 {
		t.Errorf("impersonation probes sent %d requests", hits.Load())
	}
}

// Lane L wave 11: credential-hash probe fields.
func TestLaneL20261231CredentialHashProbeNotSent(t *testing.T) {
	var updates atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			updates.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7", []models.PropertyProbe{
		{Field: "passwordHash", PlantedValue: "planted-hash"},
		{Field: "hashed_password", PlantedValue: "planted-hash"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updates.Load() != 0 {
		t.Errorf("credential-hash probes sent %d updates", updates.Load())
	}
	for _, result := range results {
		if result.Verdict != "inconclusive" {
			t.Errorf("field %s verdict = %q", result.Field, result.Verdict)
		}
	}
}

// Lane L wave 17: re-read object in name/value list shape.
func TestLaneL20261231NameValueRereadStored(t *testing.T) {
	role := "user"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			role = "planted-role"
		}
		fmt.Fprintf(w, `{"id":7,"fields":[{"name":"role","value":%q}]}`, role)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Verdict != "stored" {
		t.Errorf("results = %+v, want stored", results)
	}
}

// Lane L wave 24: nested name/value credential planted value.
func TestLaneL20261231NestedNameValuePlantedNotSent(t *testing.T) {
	var updates atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			updates.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7", []models.PropertyProbe{
		{Field: "role", PlantedValue: map[string]any{"name": "password", "value": "planted"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updates.Load() != 0 {
		t.Errorf("nested name/value probe sent %d updates", updates.Load())
	}
	if len(results) != 1 || results[0].Verdict != "inconclusive" {
		t.Errorf("results = %+v", results)
	}
}

// Lane L wave 28: conflicting name/value copies are
// ambiguous, never stored.
func TestLaneL20261231ConflictingNameValueInconclusive(t *testing.T) {
	planted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			planted = true
		}
		if planted {
			fmt.Fprint(w, `{"id":7,"fields":[{"name":"role","value":"planted-role"},{"name":"role","value":"user"}]}`)
			return
		}
		fmt.Fprint(w, `{"id":7,"fields":[{"name":"role","value":"user"}]}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	results, err := prober.Probe(update, srv.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Verdict != "inconclusive" {
		t.Errorf("results = %+v, want inconclusive", results)
	}
}

// Lane L wave 29: double-encoded dispatch value.
func TestLaneL20261231DoubleEncodedDispatchRereadRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":7,"name":"alice"}`)
	}))
	defer srv.Close()
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	prober := NewMassAssignProber(rec)
	update := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL: srv.URL + "/api/users/7", RequestBody: `{"name":"alice"}`,
	}
	if _, err := prober.Probe(update, srv.URL+"/api/users/7?action=switch%252Duser",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "planted-role"}}); err == nil {
		t.Error("double-encoded dispatch re-read accepted")
	}
	if hits.Load() != 0 {
		t.Errorf("double-encoded dispatch sent %d requests", hits.Load())
	}
}
