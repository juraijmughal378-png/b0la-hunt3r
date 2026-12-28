package massassign

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Hardening tests: adversarial shapes around the prober.
// They encode correct behaviour; failures pin real bugs.

// hardeningAPI is a flexible fake: GET returns getBody (or the
// store wrapped in data), update binds bindable fields, and
// hooks can reshape responses.
type hardeningAPI struct {
	store      map[string]any
	bindable   map[string]bool
	updateCode int
	getBody    func() any
	onUpdate   func(incoming map[string]any)
	received   []map[string]any
	methods    []string
}

func (h *hardeningAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	h.methods = append(h.methods, r.Method)
	if r.Method == http.MethodGet {
		if h.getBody != nil {
			_ = json.NewEncoder(w).Encode(h.getBody())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": h.store})
		return
	}
	body, _ := io.ReadAll(r.Body)
	var incoming map[string]any
	if err := json.Unmarshal(body, &incoming); err == nil {
		h.received = append(h.received, incoming)
		for key, value := range incoming {
			if h.bindable[key] {
				h.store[key] = value
			}
		}
		if h.onUpdate != nil {
			h.onUpdate(incoming)
		}
	}
	if h.updateCode != 0 {
		w.WriteHeader(h.updateCode)
	}
	_ = json.NewEncoder(w).Encode(h.store)
}

func hardeningProber(t *testing.T, h http.Handler) (*MassAssignProber, string) {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	rec := recorder.NewRecorder(alice, scope.DefaultScope())
	return NewMassAssignProber(rec), server.URL + "/api/users/7"
}

func hardeningProbe(t *testing.T, prober *MassAssignProber, url string, probes []models.PropertyProbe) []models.PropertyProbeResult {
	t.Helper()
	results, err := prober.Probe(updateExchange(url), url, probes)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	return results
}

// Default probes must cover camelCase spellings of every
// snake_case privileged field: JSON APIs in JS/Java stacks
// bind accountType/isVerified, not account_type/is_verified.
func TestHardeningDefaultProbesCamelCaseSpellings(t *testing.T) {
	fields := map[string]bool{}
	for _, p := range DefaultProbes("b0la-0123abcd") {
		fields[p.Field] = true
	}
	for _, want := range []string{
		"accountType", "userType", "isVerified", "isStaff",
		"discountPercentage", "isSuperuser", "is_superuser",
		"owner_id", "ownerId", "tenant_id", "tenantId",
	} {
		if !fields[want] {
			t.Errorf("default probes missing privileged field spelling %q", want)
		}
	}
}

// A field the legitimate update already sends is not a mass
// assignment: the client is allowed to write it. Probing it
// and reporting "stored" is a false positive.
func TestHardeningFieldAlreadyInUpdateBodyNotStored(t *testing.T) {
	api := &hardeningAPI{
		store:    map[string]any{"id": 7, "name": "Alice", "role": "user"},
		bindable: map[string]bool{"role": true, "name": true},
	}
	prober, url := hardeningProber(t, api)
	update := updateExchange(url)
	update.RequestBody = `{"name":"Alice","role":"user"}`
	results, err := prober.Probe(update, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if results[0].Verdict == "stored" {
		t.Fatalf("role was already in the legitimate update body; verdict must not be stored: %+v", results[0])
	}
}

// The planted value appearing in an unrelated nested branch
// (audit/echo metadata, a sibling object) is not persistence
// on the probed object.
func TestHardeningNestedEchoIsNotStored(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7, "name": "Alice"}}
	api.getBody = func() any {
		return map[string]any{
			"data":  api.store,
			"audit": map[string]any{"last_request": map[string]any{"role": api.store["echo"]}},
		}
	}
	api.onUpdate = func(incoming map[string]any) {
		// Server logs the request but binds nothing.
		api.store["echo"] = incoming["role"]
	}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict == "stored" {
		t.Fatalf("planted value only echoed in audit branch, not stored on object: %+v", results[0])
	}
}

// A sibling object in an array carrying the field must not
// confirm storage on the probed object.
func TestHardeningSiblingArrayObjectIsNotStored(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7, "name": "Alice"}}
	api.getBody = func() any {
		return map[string]any{"data": []any{
			api.store,
			map[string]any{"id": 8, "role": api.store["echo"]},
		}}
	}
	api.onUpdate = func(incoming map[string]any) { api.store["echo"] = incoming["role"] }
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict == "stored" {
		t.Fatalf("planted value on sibling array object confirmed stored: %+v", results[0])
	}
}

// Detail must never print the value found on re-read: the
// field may hold a secret (token, private note).
func TestHardeningDetailDoesNotLeakFoundValue(t *testing.T) {
	const secret = "s3cr3t-value-do-not-print"
	api := &hardeningAPI{store: map[string]any{"id": 7, "role": secret}}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "not_stored" {
		t.Fatalf("verdict = %q, want not_stored", results[0].Verdict)
	}
	if strings.Contains(results[0].Detail, secret) {
		t.Fatalf("Detail leaks found value: %q", results[0].Detail)
	}
}

// A failing re-read URL carrying a token must not leak the
// token into the result Detail.
func TestHardeningRereadErrorDoesNotLeakURLToken(t *testing.T) {
	gets := 0
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
			if gets > 1 {
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{}`))
				return
			}
		}
		api.ServeHTTP(w, r)
	})
	prober, url := hardeningProber(t, handler)
	reread := url + "?token=s3cr3t-token-value"
	results, err := prober.Probe(updateExchange(url), reread, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if strings.Contains(results[0].Detail, "s3cr3t-token-value") {
		t.Fatalf("Detail leaks reread URL token: %q", results[0].Detail)
	}
}

// Identity labels with surrounding whitespace are the same
// identity (every other module normalises labels).
func TestHardeningIdentityWhitespaceNormalised(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	prober, url := hardeningProber(t, api)
	update := updateExchange(url)
	update.IdentityLabel = " alice "
	results, err := prober.Probe(update, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("whitespace identity refused: %v", err)
	}
	if results[0].Verdict != "stored" {
		t.Fatalf("verdict = %q, want stored", results[0].Verdict)
	}
}

// Method spellings: whitespace/lowercase update methods must
// be normalised before sending, not refused or sent raw.
func TestHardeningMethodNormalised(t *testing.T) {
	for _, method := range []string{" put ", "put", "Patch"} {
		api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
		prober, url := hardeningProber(t, api)
		update := updateExchange(url)
		update.Method = method
		results, err := prober.Probe(update, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
		if err != nil {
			t.Errorf("method %q refused: %v", method, err)
			continue
		}
		if results[0].Verdict != "stored" {
			t.Errorf("method %q verdict = %q, want stored (sent methods %v)", method, results[0].Verdict, api.methods)
		}
	}
}

// Status boundaries: 201/204 updates can store; 400 is
// rejected; a 302 update (redirect to login) stored nothing
// and must not be reported stored even if a later field
// matches by echo.
func TestHardeningUpdateStatusBoundaries(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{201, "stored"}, {204, "stored"}, {400, "rejected"}, {422, "rejected"},
	} {
		api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}, updateCode: tc.code}
		prober, url := hardeningProber(t, api)
		results := hardeningProbe(t, prober, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
		if results[0].Verdict != tc.want {
			t.Errorf("update status %d verdict = %q, want %q", tc.code, results[0].Verdict, tc.want)
		}
		if results[0].UpdateStatus != tc.code {
			t.Errorf("update status %d recorded as %d", tc.code, results[0].UpdateStatus)
		}
	}
}

// Update and re-read on different origins: the re-read
// object is a different service's object, so a match there
// proves nothing about the update target.
func TestHardeningCrossOriginRereadRefused(t *testing.T) {
	updateAPI := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	prober, updateURL := hardeningProber(t, updateAPI)
	gets := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets++
		role := "user"
		if gets > 1 {
			role = "b0la-test"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "role": role})
	}))
	t.Cleanup(other.Close)
	results, err := prober.Probe(updateExchange(updateURL), other.URL+"/api/users/7",
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err == nil && len(results) > 0 && results[0].Verdict == "stored" {
		t.Fatalf("cross-origin re-read confirmed stored: %+v", results[0])
	}
	if err == nil && len(results) > 0 && results[0].Verdict != "inconclusive" {
		t.Fatalf("cross-origin re-read verdict = %q, want error or inconclusive", results[0].Verdict)
	}
}

// ValuesEqual must handle composite planted values (roles:
// ["admin"]) without panicking, and must not equate distinct
// large integers through float64 rounding.
func TestHardeningValuesEqualCompositeAndLargeInts(t *testing.T) {
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("ValuesEqual panicked on composite values: %v", r)
			}
		}()
		if !ValuesEqual([]any{"admin"}, []any{"admin"}) {
			t.Error("equal []any planted/found must be equal")
		}
		if ValuesEqual([]any{"admin"}, []any{"user"}) {
			t.Error("different []any must not be equal")
		}
	}()
	if ValuesEqual(int64(9007199254740993), int64(9007199254740992)) {
		t.Error("distinct large int64 values equated via float64")
	}
	if ValuesEqual("1", 1) || ValuesEqual(1, "1") || ValuesEqual("true", true) {
		t.Error("string/number/bool coercion must not confirm")
	}
}

// A server that stores the planted boolean/number in
// string form has still persisted the property; the verdict
// should not silently read not_stored. (Deterministic:
// exact string form of the planted value.)
func TestHardeningStringCoercedStorageDetected(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}}
	api.onUpdate = func(incoming map[string]any) {
		if v, ok := incoming["balance"]; ok {
			api.store["balance"] = json.Number("700042")
			_ = v
		}
	}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{{Field: "balance", PlantedValue: 700042}})
	if results[0].Verdict != "stored" {
		t.Fatalf("numeric storage verdict = %q, want stored", results[0].Verdict)
	}
}

// Sequential probes must not contaminate each other: the
// second probe's sent body must not carry the first planted
// field, inputs must be unmutated, and order is preserved.
func TestHardeningProbeIsolationAndImmutability(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true, "plan": true}}
	prober, url := hardeningProber(t, api)
	update := updateExchange(url)
	probes := []models.PropertyProbe{
		{Field: "role", PlantedValue: "b0la-test"},
		{Field: "plan", PlantedValue: "b0la-test"},
	}
	results, err := prober.Probe(update, url, probes)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	// Review 2026-12-28: role stored, so the plan probe
	// is not sent from the changed state at all.
	if len(api.received) != 1 {
		t.Fatalf("server received %d updates, want 1", len(api.received))
	}
	if results[1].Verdict != "inconclusive" {
		t.Fatalf("second verdict = %+v, want inconclusive after stored role", results[1])
	}
	if update.RequestBody != `{"name": "Alice"}` || probes[0].Field != "role" {
		t.Fatalf("inputs mutated: %+v %+v", update, probes)
	}
	if results[0].Field != "role" || results[1].Field != "plan" {
		t.Fatalf("result order changed: %+v", results)
	}
}

// Empty/blank probe fields and duplicate probes must not
// send nonsense injections.
func TestHardeningBlankAndDuplicateProbes(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}, bindable: map[string]bool{"role": true}}
	prober, url := hardeningProber(t, api)
	probes := []models.PropertyProbe{
		{Field: "", PlantedValue: "b0la-test"},
		{Field: "  ", PlantedValue: "b0la-test"},
		{Field: "role", PlantedValue: "b0la-test"},
		{Field: "role", PlantedValue: "b0la-test"},
	}
	results, err := prober.Probe(updateExchange(url), url, probes)
	if err == nil {
		for _, r := range results {
			if strings.TrimSpace(r.Field) == "" && r.Verdict == "stored" {
				t.Fatalf("blank field probe reported stored: %+v", r)
			}
		}
		// Duplicate identical probe: second run's baseline is
		// stale (value already stored by the first), so it
		// must not independently claim stored.
		stored := 0
		for _, r := range results {
			if r.Field == "role" && r.Verdict == "stored" {
				stored++
			}
		}
		if stored > 1 {
			t.Fatalf("duplicate probe claimed stored %d times on a stale baseline", stored)
		}
	}
	for _, body := range api.received {
		if _, ok := body[""]; ok {
			t.Fatalf("blank field was injected: %v", body)
		}
	}
}

// Run markers must be unique enough that a planted value
// cannot collide with another run/object: at least 64 bits.
func TestHardeningRunMarkerEntropy(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		m := NewRunMarker()
		if seen[m] {
			t.Fatalf("duplicate run marker %q within 200 runs", m)
		}
		seen[m] = true
		if len(strings.TrimPrefix(m, "b0la-")) < 16 {
			t.Fatalf("run marker %q carries under 64 bits of entropy", m)
		}
	}
}

// Benign lookalike fields in the re-read (role_name,
// user_role_label) must not confirm the probed field.
func TestHardeningBenignLookalikeFields(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7, "role_name": "b0la-test", "user_role_label": "b0la-test"}}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict == "stored" {
		t.Fatalf("lookalike fields confirmed stored: %+v", results[0])
	}
}
