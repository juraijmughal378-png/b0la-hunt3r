package massassign

import (
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: error-message leakage,
// ambiguous re-read candidates, baseline refresh after a
// refused update, ValuesEqual numeric shapes, origin
// spellings, probe-field spelling normalisation, re-read
// object identity, weak planted values, and probe caps.

// Identity labels and recorded methods are operator/recording
// controlled strings; neither may ride verbatim into an error
// (a label can be a token, a method can carry forged log text).
func TestH19ErrorMessagesDoNotLeakLabelOrMethod(t *testing.T) {
	const secret = "sk-live-h19secretvalue"
	api := &hardeningAPI{store: map[string]any{"id": 7}}
	prober, url := hardeningProber(t, api)
	update := updateExchange(url)
	update.IdentityLabel = secret
	_, err := prober.Probe(update, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err == nil {
		t.Fatal("foreign identity was not refused")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("identity error leaks label: %q", err.Error())
	}
	update = updateExchange(url)
	update.Method = "GET " + secret + "\nforged: stored"
	_, err = prober.Probe(update, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if err == nil {
		t.Fatal("non-update method was not refused")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "\n") {
		t.Fatalf("method error leaks recorded method: %q", err.Error())
	}
	if len(api.methods) != 0 {
		t.Fatalf("traffic sent before input refusal: %v", api.methods)
	}
}

// When the re-read carries the field under several spellings or
// wrappers with different values, one planted-looking copy (an
// echo) beside a different stored value proves nothing: the
// verdict must be inconclusive, never stored.
func TestH19AmbiguousRereadCandidatesNotStored(t *testing.T) {
	// Case-variant twins: Role echoes the plant, ROLE is the
	// stored value.
	api := &hardeningAPI{store: map[string]any{"id": 7}}
	api.getBody = func() any {
		role := "user"
		if v, ok := api.store["echo"]; ok {
			role = v.(string)
		}
		return map[string]any{"id": 7, "Role": role, "ROLE": "user"}
	}
	api.onUpdate = func(incoming map[string]any) { api.store["echo"] = incoming["role"] }
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "inconclusive" {
		t.Fatalf("case-variant twins verdict = %q, want inconclusive (%+v)",
			results[0].Verdict, results[0])
	}
	// Wrapper twins: user branch echoes, data branch is the
	// stored object.
	api = &hardeningAPI{store: map[string]any{"id": 7}}
	api.getBody = func() any {
		role := "user"
		if v, ok := api.store["echo"]; ok {
			role = v.(string)
		}
		return map[string]any{
			"user": map[string]any{"role": role},
			"data": map[string]any{"id": 7, "role": "user"},
		}
	}
	api.onUpdate = func(incoming map[string]any) { api.store["echo"] = incoming["role"] }
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "inconclusive" {
		t.Fatalf("wrapper twins verdict = %q, want inconclusive (%+v)",
			results[0].Verdict, results[0])
	}
	// Agreeing twins still confirm: both spellings planted.
	api = &hardeningAPI{store: map[string]any{"id": 7},
		bindable: map[string]bool{"role": true}}
	api.getBody = func() any {
		return map[string]any{"id": 7, "role": api.store["role"], "Role": api.store["role"]}
	}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "stored" {
		t.Fatalf("agreeing twins verdict = %q, want stored (%+v)",
			results[0].Verdict, results[0])
	}
}

// A refused (4xx) or failed (5xx) update may still have stored
// and mirrored the plant server-side. The baseline must be
// refreshed after it, or the next probe claims the mirrored
// value as its own storage.
func TestH19RefusedUpdateRefreshesBaseline(t *testing.T) {
	for _, code := range []int{422, 500} {
		updates := 0
		api := &hardeningAPI{store: map[string]any{"id": 7}}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				updates++
				if updates == 1 {
					// Bind + mirror, then refuse.
					api.bindable = map[string]bool{"role": true}
					api.onUpdate = func(incoming map[string]any) {
						api.store["plan"] = incoming["role"]
					}
					api.updateCode = code
				} else {
					api.bindable = map[string]bool{"plan": true}
					api.onUpdate = nil
					api.updateCode = 200
				}
			}
			api.ServeHTTP(w, r)
		})
		prober, url := hardeningProber(t, handler)
		results := hardeningProbe(t, prober, url, []models.PropertyProbe{
			{Field: "role", PlantedValue: "b0la-test"},
			{Field: "plan", PlantedValue: "b0la-test"},
		})
		if results[1].Verdict == "stored" {
			t.Errorf("status %d: mirrored value claimed stored by second probe: %+v",
				code, results[1])
		}
	}
}

// ValuesEqual: every Go numeric type compares numerically,
// non-finite floats never confirm, invalid json.Number
// spellings never equate, and huge exponents cannot force an
// unbounded rational expansion.
func TestH19ValuesEqualNumericShapes(t *testing.T) {
	for _, planted := range []any{
		int8(7), int16(7), int32(7), uint(7), uint32(7), uint64(7), float32(7),
	} {
		if !ValuesEqual(planted, json.Number("7")) {
			t.Errorf("ValuesEqual(%T(7), 7) = false, want true", planted)
		}
		if ValuesEqual(planted, json.Number("8")) {
			t.Errorf("ValuesEqual(%T(7), 8) = true, want false", planted)
		}
	}
	if ValuesEqual(math.NaN(), math.NaN()) {
		t.Error("NaN equated with NaN")
	}
	if ValuesEqual(math.Inf(1), math.Inf(1)) {
		t.Error("+Inf equated with +Inf")
	}
	for _, bad := range []string{"1/2", "01", "+1", " 1", "1 ", "0x1", "1_0"} {
		if ValuesEqual(json.Number(bad), json.Number("1")) ||
			ValuesEqual(json.Number(bad), 1) ||
			ValuesEqual(1, json.Number(bad)) {
			t.Errorf("invalid json.Number %q equated with 1", bad)
		}
	}
	if !ValuesEqual(json.Number("1e100000"), json.Number("1e100000")) {
		t.Error("identical huge exponents must stay equal")
	}
	if ValuesEqual(json.Number("1e100000"), json.Number("2e100000")) {
		t.Error("distinct huge exponents equated")
	}
	if ValuesEqual(json.Number("1e999999999999999999"), json.Number("2e999999999999999999")) {
		t.Error("distinct overflowing exponents equated")
	}
}

// Origin spellings: leading-zero default ports and expanded
// IPv6 name the same origin; an empty host names no origin at
// all and must never compare equal.
func TestH19SameOriginSpellings(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://app.example.test/api", "https://app.example.test:0443/api"},
		{"http://app.example.test/api", "http://app.example.test:080/api"},
		{"http://[::1]:8080/api", "http://[0:0:0:0:0:0:0:1]:8080/api"},
		{"http://127.0.0.1:8080/api", "http://[::ffff:127.0.0.1]:8080/api"},
	} {
		if !sameOrigin(pair[0], pair[1]) {
			t.Errorf("sameOrigin(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{
		{"http:///api/users/7", "http:///api/users/8"},
		{"https://app.example.test:0444/api", "https://app.example.test/api"},
		{"https://app.example.test:0/api", "https://app.example.test/api"},
		{"http://[fe80::1%25eth0]/api", "http://[fe80::1%25eth1]/api"},
	} {
		if sameOrigin(pair[0], pair[1]) {
			t.Errorf("sameOrigin(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}

// Probe fields spelled with fullwidth or format characters are
// the same property: they must not dodge the legitimate-body
// guard or the duplicate guard, and the sent key is the plain
// spelling.
func TestH19FieldSpellingNormalisation(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7},
		bindable: map[string]bool{"role": true}}
	prober, url := hardeningProber(t, api)
	update := updateExchange(url)
	update.RequestBody = `{"name":"Alice","role":"user"}`
	results, err := prober.Probe(update, url,
		[]models.PropertyProbe{{Field: "ｒｏｌｅ", PlantedValue: "b0la-test"}})
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if results[0].Verdict == "stored" || len(api.received) != 0 {
		t.Fatalf("fullwidth legit field probed: %+v received=%v", results[0], api.received)
	}
	api = &hardeningAPI{store: map[string]any{"id": 7},
		bindable: map[string]bool{"role": true}}
	prober, url = hardeningProber(t, api)
	results = hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: "ro\u200ble", PlantedValue: "b0la-test"},
		{Field: "ｒｏｌｅ", PlantedValue: "b0la-test"},
	})
	if results[0].Verdict != "stored" || results[0].Field != "role" {
		t.Fatalf("format-char field result = %+v, want stored role", results[0])
	}
	if len(api.received) != 1 {
		t.Fatalf("spelling-variant duplicates sent %d injections, want 1", len(api.received))
	}
}

// If the re-read object identity changes between baseline and
// post-update read, a planted value on the swapped object
// proves nothing about the probed object.
func TestH19RereadObjectIdentitySwapInconclusive(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}}
	gets := 0
	api.getBody = func() any {
		gets++
		if gets == 1 {
			return map[string]any{"data": map[string]any{"id": 7, "role": "user"}}
		}
		return map[string]any{"data": map[string]any{"id": 8, "role": "b0la-test"}}
	}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "role", PlantedValue: "b0la-test"}})
	if results[0].Verdict != "inconclusive" {
		t.Fatalf("swapped-object verdict = %q, want inconclusive (%+v)",
			results[0].Verdict, results[0])
	}
}

// A weak planted value (false/0/""/null) appearing where the
// field was absent at baseline may be a server default, not
// binding: inconclusive, no injection. The same value replacing
// a different baseline value is a real change and still proves.
func TestH19WeakPlantedValueNeedsBaseline(t *testing.T) {
	for _, probe := range []models.PropertyProbe{
		{Field: "is_admin", PlantedValue: false},
		{Field: "balance", PlantedValue: 0},
		{Field: "role", PlantedValue: ""},
		{Field: "plan", PlantedValue: nil},
	} {
		api := &hardeningAPI{store: map[string]any{"id": 7},
			bindable: map[string]bool{probe.Field: true}}
		prober, url := hardeningProber(t, api)
		results := hardeningProbe(t, prober, url, []models.PropertyProbe{probe})
		if results[0].Verdict != "inconclusive" || len(api.received) != 0 {
			t.Errorf("weak plant %+v: verdict %q received %d, want inconclusive/0",
				probe, results[0].Verdict, len(api.received))
		}
	}
	api := &hardeningAPI{store: map[string]any{"id": 7, "is_admin": true},
		bindable: map[string]bool{"is_admin": true}}
	prober, url := hardeningProber(t, api)
	results := hardeningProbe(t, prober, url,
		[]models.PropertyProbe{{Field: "is_admin", PlantedValue: false}})
	if results[0].Verdict != "stored" {
		t.Fatalf("baseline-change weak plant verdict = %q, want stored (%+v)",
			results[0].Verdict, results[0])
	}
}

// Probe volume and field size are capped before any traffic:
// an accidental huge probe list must not flood the target.
func TestH19ProbeCapsBeforeTraffic(t *testing.T) {
	api := &hardeningAPI{store: map[string]any{"id": 7}}
	prober, url := hardeningProber(t, api)
	probes := make([]models.PropertyProbe, 513)
	for i := range probes {
		probes[i] = models.PropertyProbe{Field: "role", PlantedValue: "b0la-test"}
	}
	if _, err := prober.Probe(updateExchange(url), url, probes); err == nil {
		t.Fatal("513 probes were not refused")
	}
	if len(api.methods) != 0 {
		t.Fatalf("traffic sent before probe-cap refusal: %v", api.methods)
	}
	api = &hardeningAPI{store: map[string]any{"id": 7}}
	prober, url = hardeningProber(t, api)
	results := hardeningProbe(t, prober, url, []models.PropertyProbe{
		{Field: strings.Repeat("r", 129), PlantedValue: "b0la-test"},
	})
	if results[0].Verdict != "inconclusive" || len(api.received) != 0 {
		t.Fatalf("oversize field result = %+v received=%d, want inconclusive/0",
			results[0], len(api.received))
	}
}
