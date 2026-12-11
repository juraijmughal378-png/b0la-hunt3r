package webhook

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the destination classifier, the JSON
// parameter collector and the small helpers the main
// tests do not reach.

func TestClassifyDestinationBranches(t *testing.T) {
	cases := []struct {
		value    string
		category hostCategory
		ok       bool
	}{
		{"", categoryNone, false},
		{"   ", categoryNone, false},
		{"not a url at all", categoryNone, false},
		{"https://169.254.169.254/latest/meta-data/", categoryMetadata, true},
		{"http://metadata.google.internal/", categoryMetadata, true},
		{"http://100.100.100.200/", categoryMetadata, true},
		{"http://localhost:8080/hook", categoryInternal, true},
		{"//127.0.0.1/hook", categoryInternal, true},
		{"http://192.168.1.10/hook", categoryInternal, true},
		{"http://10.0.0.5/hook", categoryInternal, true},
		{"http://172.16.0.1/hook", categoryInternal, true},
		{"http://169.254.10.20/hook", categoryInternal, true},
		{"http://0.0.0.0/hook", categoryInternal, true},
		{"http://8.8.8.8/hook", categoryExternal, true},
		{"https://hooks.example.com/cb", categoryExternal, true},
		{"https://svc.local/hook", categoryInternal, true},
		{"https://svc.internal/hook", categoryInternal, true},
		{"https://intranet/hook", categoryInternal, true},
		{"https://example.com./hook", categoryExternal, true}, // trailing dot stripped
		{"HTTPS://LOCALHOST/hook", categoryInternal, true},    // host lowercased
	}
	for _, c := range cases {
		cat, ok := classifyDestination(c.value)
		if ok != c.ok || cat != c.category {
			t.Errorf("classifyDestination(%q) = (%v, %v), want (%v, %v)",
				c.value, cat, ok, c.category, c.ok)
		}
	}
}

func TestCollectJSONParamsBranches(t *testing.T) {
	ex := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL:         "https://api.example.test/v1/webhooks",
		Status:      200,
		RequestBody: `{"url": "https://hooks.example.com/cb", "nested": {"deep": "x"}, "list": [{"a": "1"}, "plain"], "count": 3}`,
	}
	params := requestParams(ex)
	names := map[string]bool{}
	for _, p := range params {
		names[p.name] = true
	}
	for _, want := range []string{"url", "nested", "deep", "list", "a", "count"} {
		if !names[want] {
			t.Errorf("param %q missing: %+v", want, params)
		}
	}
	// A non-string signature field counts as present with
	// an empty value.
	found := false
	for _, p := range params {
		if p.name == "count" && p.value == "" {
			found = true
		}
	}
	if !found {
		t.Errorf("non-string field should be present with empty value: %+v", params)
	}
	// Form-encoded bodies yield parameters too.
	ex.RequestBody = "callback_url=https%3A%2F%2Fhooks.example.com%2Fcb&token=abc"
	params = requestParams(ex)
	if len(params) == 0 {
		t.Fatalf("form body yielded no params")
	}
	// A body that is neither JSON nor a query string is
	// still parsed as query pairs by ParseQuery: a bare
	// key with no "=" is one parameter with an empty
	// value. That is the stdlib behaviour, not a leak.
	ex.RequestBody = "plain text, not structured"
	params = requestParams(ex)
	if len(params) != 1 || params[0].name != "plain text, not structured" {
		t.Fatalf("bare-key body: %+v", params)
	}
	// A BOM-prefixed JSON body is still parsed.
	ex.RequestBody = "\ufeff{\"url\": \"https://hooks.example.com/cb\"}"
	params = requestParams(ex)
	if len(params) == 0 {
		t.Fatalf("BOM body yielded no params")
	}
	// An unparseable URL still yields body parameters.
	ex.URL = "://bad url"
	ex.RequestBody = `{"url": "https://hooks.example.com/cb"}`
	params = requestParams(ex)
	if len(params) == 0 {
		t.Fatalf("bad URL should still yield body params")
	}
}

func TestRankAndOnlyRefusedEdges(t *testing.T) {
	if rank("no-such-verdict") != 8 {
		t.Fatalf("unknown verdict rank = %d, want 8", rank("no-such-verdict"))
	}
	if rank(VerdictMetadataCallback) != 0 || rank(VerdictInconclusive) != 7 {
		t.Fatalf("known ranks wrong")
	}
	if onlyRefused(nil) {
		t.Fatal("empty statuses are not refused-only")
	}
	if !onlyRefused([]int{400, 404, 429}) {
		t.Fatal("4xx only should be refused-only")
	}
	// A 5xx is a server error, not a refusal: it does
	// not count as refused-only.
	if onlyRefused([]int{400, 500}) {
		t.Fatal("a 500 is not a refusal")
	}
	if onlyRefused([]int{200, 404}) {
		t.Fatal("a 200 is not refused-only")
	}
	if onlyRefused([]int{301, 404}) {
		t.Fatal("a 3xx is not refused-only")
	}
}

func TestIsWebhookPathEdges(t *testing.T) {
	if isWebhookPath("://bad url") {
		t.Fatal("unparseable URL must not be a webhook path")
	}
	if !isWebhookPath("https://api.example.test/v1/my-webhook-handler") {
		t.Fatal("segment containing webhook must match")
	}
	if !isWebhookPath("https://api.example.test/v1/callbacks") {
		t.Fatal("callbacks segment must match")
	}
	if !isWebhookPath("https://api.example.test/v1/webhooks-are-here") {
		// "webhooks-are-here" contains "webhook" as a
		// substring: the contains branch matches it.
		t.Fatal("contains-branch should match hyphenated segment")
	}
	if isWebhookPath("https://api.example.test/v1/orders") {
		t.Fatal("orders is not a webhook path")
	}
}

func TestEndpointTemplateEdges(t *testing.T) {
	if got := endpointTemplate("://bad url"); got != "/" {
		t.Fatalf("bad URL template = %q, want /", got)
	}
	// The template keeps scheme and host, folding only
	// the ID segment.
	if got := endpointTemplate("https://api.example.test/v1/users/42/hooks"); got != "https://api.example.test/v1/users/{id}/hooks" {
		t.Fatalf("template = %q", got)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were Detail's endpoint-served
// and refused sentences, the sort's method/kind/param
// tiebreaks, rank's endpoint-served verdict,
// collectJSONParams' depth cap, and
// classifyDestination's bare "//" form.
func TestDetailEndpointServedAndRefused(t *testing.T) {
	served := Entry{Method: "POST", Endpoint: "https://api.example.test/v1/webhooks", Verdict: VerdictEndpointServed, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if got := served.Detail(); !strings.Contains(got, "is a webhook-shaped endpoint served 2xx") {
		t.Fatalf("served Detail = %q", got)
	}
	refused := Entry{Method: "POST", Endpoint: "https://api.example.test/v1/webhooks", Verdict: VerdictRefused, Hits: 2, Identities: []string{"alice"}, Statuses: []int{403}}
	if got := refused.Detail(); !strings.Contains(got, "is webhook-shaped and every recorded attempt was refused 4xx") {
		t.Fatalf("refused Detail = %q", got)
	}
}

func TestRankEndpointServed(t *testing.T) {
	if rank(VerdictEndpointServed) != 5 {
		t.Fatalf("rank = %d, want 5", rank(VerdictEndpointServed))
	}
	if rank("unknown-verdict") != 8 {
		t.Fatalf("unknown rank = %d, want 8", rank("unknown-verdict"))
	}
}

func TestCollectJSONParamsDepthCap(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 70) + `{"url": "https://hooks.example.com/cb"}` + strings.Repeat(`}`, 70)
	parsed, err := jsonx.Parse([]byte(deep))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out := []param{}
	collectJSONParams(parsed, 0, &out)
	for _, p := range out {
		if p.name == "url" {
			t.Fatalf("over-deep url must not be collected: %+v", out)
		}
	}
}

func TestClassifyDestinationBareSlashes(t *testing.T) {
	if cat, ok := classifyDestination("//"); ok || cat != categoryNone {
		t.Fatalf("bare // = (%v, %v), want (none, false)", cat, ok)
	}
}

func TestSortMethodKindParamTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "PUT", "https://api.example.test/v1/webhooks", 200, `{"url": "https://hooks.example.com/cb"}`, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/webhooks", 200, `{"url": "https://hooks.example.com/cb"}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	// Same verdict and endpoint: method order decides.
	if entries[0].Method != "POST" || entries[1].Method != "PUT" {
		t.Fatalf("order = %s, %s", entries[0].Method, entries[1].Method)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were the sort's kind and param
// tiebreaks: same verdict, method and endpoint, with
// different kinds (a refused callback field vs a
// refused receiver payload) and with the same kind
// but different callback params.
func TestSortKindTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/webhooks", 403, `{"callback_url": "https://hooks.example.test/a"}`, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/webhooks", 403, `{}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	// Both refused: kind order decides — callback_field
	// before receiver_payload.
	if entries[0].Kind != KindCallbackField || entries[1].Kind != KindReceiverPayload {
		t.Fatalf("kind order = %s, %s", entries[0].Kind, entries[1].Kind)
	}
	if entries[0].Verdict != VerdictRefused || entries[1].Verdict != VerdictRefused {
		t.Fatalf("verdicts = %s, %s", entries[0].Verdict, entries[1].Verdict)
	}
}

func TestSortParamTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/webhooks", 403, `{"webhook_url": "https://hooks.example.test/b"}`, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/webhooks", 403, `{"callback_url": "https://hooks.example.test/a"}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	// Same kind, same verdict: param order decides.
	if entries[0].Param != "callback_url" || entries[1].Param != "webhook_url" {
		t.Fatalf("param order = %s, %s", entries[0].Param, entries[1].Param)
	}
}
