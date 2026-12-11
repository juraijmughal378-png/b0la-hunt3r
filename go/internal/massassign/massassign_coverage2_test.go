package massassign

import (
	"net/http"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// textHandler answers every request with plain text.
type textHandler string

func (h textHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(string(h)))
}

// flakyGetHandler serves the first GET normally and
// fails every later GET with 500.
type flakyGetHandler struct {
	inner http.Handler
	gets  *int
}

func (h *flakyGetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		*h.gets++
		if *h.gets > 1 {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{}`))
			return
		}
	}
	h.inner.ServeHTTP(w, r)
}

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were DefaultProbes' unparseable
// marker suffix, pythonRepr's default form, Probe's
// nil-probes default, reread's non-JSON body, probeOne's
// out-of-scope update, and probeOne's failing re-read
// after the update.
//
// Two branches stay uncovered by design and are noted
// here, not faked: NewRunMarker's crypto/rand failure
// fallback (unforceable in a test) and toFloat's default
// (numbersEqual is only reached when both sides are
// numbers, so it cannot fire).
func TestDefaultProbesUnparseableMarker(t *testing.T) {
	probes := DefaultProbes("b0la")
	for _, p := range probes {
		if n, ok := p.PlantedValue.(int); ok && n != 700000 {
			t.Fatalf("unparseable marker number = %d, want 700000", n)
		}
	}
	probes = DefaultProbes("b0la-zzzz")
	for _, p := range probes {
		if n, ok := p.PlantedValue.(int); ok && n != 700000 {
			t.Fatalf("non-hex marker number = %d, want 700000", n)
		}
	}
	// A hex suffix derives the number.
	probes = DefaultProbes("b0la-0000000a")
	for _, p := range probes {
		if n, ok := p.PlantedValue.(int); ok && n != 700010 {
			t.Fatalf("hex marker number = %d, want 700010", n)
		}
	}
}

func TestPythonReprDefault(t *testing.T) {
	if got := pythonRepr(42); got != "42" {
		t.Fatalf("int repr = %q", got)
	}
	if got := pythonRepr(3.14); got != "3.14" {
		t.Fatalf("float repr = %q", got)
	}
	if got := pythonRepr(nil); got != "None" {
		t.Fatalf("nil repr = %q", got)
	}
}

func TestProbeNilProbesUsesDefaults(t *testing.T) {
	handler := &apiHandler{store: map[string]any{"name": "Alice"}, bindable: map[string]bool{}}
	prober, _, url := newProber(t, handler)
	results, err := prober.Probe(updateExchange(url), url, nil)
	if err != nil {
		t.Fatalf("Probe(nil) = %v", err)
	}
	want := len(DefaultProbes("b0la-x"))
	if len(results) != want {
		t.Fatalf("results = %d, want %d default probes", len(results), want)
	}
	for _, r := range results {
		if r.Verdict != "not_stored" {
			t.Fatalf("result %+v, want not_stored (server binds nothing)", r)
		}
	}
}

func TestRereadNonJSONObjectIsRefused(t *testing.T) {
	// The apiHandler always returns JSON, so use a raw
	// handler that returns plain text instead.
	prober2, _, url2 := newProber(t, textHandler("not json"))
	_, err := prober2.Probe(updateExchange(url2), url2, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}})
	if err == nil || !strings.Contains(err.Error(), "did not return a JSON object") {
		t.Fatalf("err = %v, want non-JSON re-read error", err)
	}
}

func TestProbeOneOutOfScopeUpdate(t *testing.T) {
	handler := &apiHandler{store: map[string]any{"name": "Alice"}, bindable: map[string]bool{}}
	prober, _, url := newProber(t, handler)
	// Baseline re-read is in scope; the update itself is
	// out of scope, so probeOne's request fails.
	_, err := prober.Probe(updateExchange("https://example.com/api/users/7"), url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}})
	if err == nil {
		t.Fatalf("expected an out-of-scope error for the update")
	}
}

func TestProbeOneFailingRereadAfterUpdate(t *testing.T) {
	gets := 0
	handler := &apiHandler{store: map[string]any{"name": "Alice"}, bindable: map[string]bool{"role": true}}
	// Wrap: first GET serves the baseline, later GETs fail.
	wrapped := &flakyGetHandler{inner: handler, gets: &gets}
	prober, _, url := newProber(t, wrapped)
	results, err := prober.Probe(updateExchange(url), url, []models.PropertyProbe{{Field: "role", PlantedValue: "b0la-x"}})
	if err != nil {
		t.Fatalf("Probe = %v", err)
	}
	if len(results) != 1 || results[0].Verdict != "inconclusive" {
		t.Fatalf("results = %+v, want one inconclusive", results)
	}
	if !strings.Contains(results[0].Detail, "not 200") {
		t.Fatalf("detail = %q, want the re-read failure", results[0].Detail)
	}
}
