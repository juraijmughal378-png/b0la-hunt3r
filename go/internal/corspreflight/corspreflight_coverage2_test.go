package corspreflight

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's multi-identity and
// refused sentences, Analyze's unparseable-URL skip,
// the sort's endpoint tiebreak, only4xx's empty list,
// collectJSONOriginValues' depth cap and array walk,
// and endpointTemplate's hostless form.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		entry Entry
		want  string
	}{
		{Entry{Method: "OPTIONS", Endpoint: "https://api.example.test/v1/x", Verdict: VerdictPreflightServedMultiIdentity, Identities: []string{"alice", "bob"}, Hits: 2, Statuses: []int{200}}, "multiple identities"},
		{Entry{Method: "OPTIONS", Endpoint: "https://api.example.test/v1/x", Verdict: VerdictPreflightServed, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}, "single identity"},
		{Entry{Method: "GET", Endpoint: "https://api.example.test/v1/x", Verdict: VerdictOriginParamReflected, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}, "body echo only"},
		{Entry{Method: "OPTIONS", Endpoint: "https://api.example.test/v1/x", Verdict: VerdictPreflightRefused, Identities: []string{"alice"}, Hits: 2, Statuses: []int{403, 404}}, "every recorded OPTIONS exchange was refused 4xx"},
	}
	for _, tc := range cases {
		if got := tc.entry.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.entry.Verdict, got, tc.want)
		}
	}
}

func TestAnalyzeSkipsUnparseableURL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "://bad url", 200, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test/v1/x", 200, "", ""),
	})
	if len(entries) != 1 || entries[0].Endpoint != "https://api.example.test/v1/x" {
		t.Fatalf("entries = %+v, want only the parseable one", entries)
	}
}

func TestOnly4xxEmpty(t *testing.T) {
	if only4xx(nil) {
		t.Fatalf("empty status list must not be only-4xx")
	}
}

func TestCollectJSONOriginValuesEdges(t *testing.T) {
	// Depth 0 collects nothing.
	values := []string{}
	collectJSONOriginValues(map[string]any{"origin": "https://evil.example.test/"}, "", 0, &values)
	if len(values) != 0 {
		t.Fatalf("depth-0 values = %v", values)
	}
	// Array of objects: the walk descends, keeping the
	// enclosing key.
	values = []string{}
	collectJSONOriginValues([]any{map[string]any{"origin": "https://evil.example.test/"}}, "origin", 3, &values)
	if len(values) != 1 || values[0] != "https://evil.example.test/" {
		t.Fatalf("array values = %v", values)
	}
	// A non-origin string key is not collected.
	values = []string{}
	collectJSONOriginValues(map[string]any{"callback": "https://evil.example.test/"}, "", 3, &values)
	if len(values) != 0 {
		t.Fatalf("non-origin values = %v", values)
	}
}

func TestEndpointTemplateHostless(t *testing.T) {
	parsed, err := url.Parse("/v1/orders/4242")
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	if got := endpointTemplate(parsed); got != "/v1/orders/{id}" {
		t.Fatalf("hostless template = %q", got)
	}
}

func TestSortEndpointTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://api.example.test/zeta", 200, "", ""),
		ex("alice", "OPTIONS", "https://api.example.test/alpha", 200, "", ""),
	})
	if len(entries) != 2 || entries[0].Endpoint != "https://api.example.test/alpha" || entries[1].Endpoint != "https://api.example.test/zeta" {
		t.Fatalf("order = %+v", entries)
	}
}
