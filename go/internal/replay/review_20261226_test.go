package replay

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26 adversarial lane: body-carrier tunnels,
// nil/zero construction, unbounded inputs, fragment leakage
// into the exchange, oversized trace headers, error echo.

func reviewServer(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Big", strings.Repeat("A", 20000)+"tail-secret-12345")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestReview20261226BodyCarrierMethodTunnelRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	bodies := []string{
		"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n",
		"<request><_method>DELETE</_method></request>",
		"<request><_method> DELETE </_method></request>",
	}
	for _, body := range bodies {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob)
		if err == nil {
			t.Fatalf("body %q replayed, want refusal", body)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("tunnel bodies sent %d requests, want 0", hits.Load())
	}
	// Positive controls: benign multipart/XML bodies replay.
	for _, body := range []string{
		"--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--\r\n",
		"<request><note>hello</note></request>",
	} {
		res, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob)
		if err != nil || res.Exchange.Status != 200 {
			t.Fatalf("benign body %q: err=%v status=%d", body, err, res.Exchange.Status)
		}
	}
}

func TestReview20261226OverrideHeaderSpellingsGated(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	for _, name := range []string{"Method-Override", "Http-Method-Override", "X-Override-Method"} {
		as := models.Identity{Label: "bob", AuthHeaders: map[string]string{name: "DELETE"}}
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
		}, as)
		if err == nil {
			t.Fatalf("override header %s sent without opt-in", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("override headers sent %d requests, want 0", hits.Load())
	}
}

func TestReview20261226NilAndZeroEngineFailClosed(t *testing.T) {
	var nilEngine *Engine
	if nilEngine.AllowsWrites() {
		t.Fatal("nil engine AllowsWrites = true")
	}
	if err := nilEngine.CheckScope("http://127.0.0.1/x"); err == nil {
		t.Fatal("nil engine CheckScope = nil")
	}
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: "http://127.0.0.1/x"}
	if _, err := nilEngine.Replay(context.Background(), rec, bob); err == nil {
		t.Fatal("nil engine Replay = nil error")
	}
	if _, err := nilEngine.ReplayFresh(context.Background(), rec, bob); err == nil {
		t.Fatal("nil engine ReplayFresh = nil error")
	}
	zero := &Engine{}
	if _, err := zero.Replay(context.Background(), rec, bob); err == nil {
		t.Fatal("zero engine Replay = nil error")
	}
	e := fastEngine()
	//nolint:staticcheck // deliberately nil context
	if _, err := e.Replay(nil, rec, bob); err == nil {
		t.Fatal("nil context Replay = nil error")
	}
}

func TestReview20261226TimeoutCapped(t *testing.T) {
	e := NewEngine(Options{Client: &http.Client{Timeout: 24 * time.Hour}})
	if e.client.Timeout > 2*time.Minute {
		t.Fatalf("timeout = %v, want capped like the recorder", e.client.Timeout)
	}
}

func TestReview20261226UnboundedInputsRefusedBeforeTraffic(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	base := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1"}

	big := base
	big.RequestBody = strings.Repeat("x", (8<<20)+1)
	if _, err := e.Replay(context.Background(), big, bob); err == nil {
		t.Fatal("oversized request body replayed")
	}

	many := base
	for i := 0; i < 2000; i++ {
		many.RequestHeaders = append(many.RequestHeaders,
			models.HeaderRecord{Name: "Accept", Present: true, Value: "application/json"})
	}
	if _, err := e.Replay(context.Background(), many, bob); err == nil {
		t.Fatal("oversized recorded header list replayed")
	}

	headers := map[string]string{}
	for i := 0; i < 500; i++ {
		headers[fmt.Sprintf("X-H-%d", i)] = "v"
	}
	if _, err := e.Replay(context.Background(), base,
		models.Identity{Label: "bob", AuthHeaders: headers}); err == nil {
		t.Fatal("oversized identity header map replayed")
	}

	longValue := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"Authorization": "Bearer " + strings.Repeat("t", 20000)}}
	if _, err := e.Replay(context.Background(), base, longValue); err == nil {
		t.Fatal("oversized identity header value replayed")
	}
	if hits.Load() != 0 {
		t.Fatalf("unbounded inputs sent %d requests, want 0", hits.Load())
	}
	// Positive control still works.
	res, err := e.Replay(context.Background(), base, bob)
	if err != nil || res.Exchange.Status != 200 {
		t.Fatalf("positive control: err=%v status=%d", err, res.Exchange.Status)
	}
}

func TestReview20261226ExchangeURLFragmentStripped(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	res, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1?page=2#access_token=fragment-secret-12345",
	}, bob)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if strings.Contains(res.Exchange.URL, "fragment-secret-12345") ||
		strings.Contains(res.Exchange.URL, "#") {
		t.Fatalf("exchange URL kept fragment: %s", res.Exchange.URL)
	}
	if !strings.Contains(res.Exchange.URL, "page=2") {
		t.Fatalf("exchange URL lost query: %s", res.Exchange.URL)
	}
}

func TestReview20261226TraceOversizedHeaderPlaceholder(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	res, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
	}, bob)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	v := res.Trace.ResponseHeaders["X-Big"]
	if len(v) > 8192 || strings.Contains(v, "tail-secret-12345") {
		t.Fatalf("trace kept oversized header value (len %d)", len(v))
	}
	if v == "" {
		t.Fatal("trace dropped oversized header entirely; want presence placeholder")
	}
}

func TestReview20261226IdentityErrorDoesNotEchoLongName(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	secretName := "pasted-secret-name-" + strings.Repeat("s", 200)
	as := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		secretName + " bad": "v"}}
	_, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
	}, as)
	if err == nil {
		t.Fatal("invalid identity header accepted")
	}
	if strings.Contains(err.Error(), "pasted-secret-name-") {
		t.Fatalf("error echoed supplied header name: %v", err)
	}
}
