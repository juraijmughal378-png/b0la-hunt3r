package existoracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, ResponseBody: body}
}

func TestEndpointTemplateCollapsesIDSegments(t *testing.T) {
	cases := map[string]string{
		"GET http://127.0.0.1:8888/identity/api/users/1043":    "GET /identity/api/users/{id}",
		"GET /api/orders/550e8400-e29b-41d4-a716-446655440000": "GET /api/orders/{id}",
		"GET /api/things/507f1f77bcf86cd799439011":             "GET /api/things/{id}",
		"GET /api/orders/1043/items/7?verbose=1":               "GET /api/orders/{id}/items/{id}",
		"get /api/users":                                       "GET /api/users",
	}
	for in, want := range cases {
		parts := strings.SplitN(in, " ", 2)
		if got := EndpointTemplate(parts[0], parts[1]); got != want {
			t.Errorf("EndpointTemplate(%q, %q) = %q, want %q", parts[0], parts[1], got, want)
		}
	}
}

func TestEndpointTemplateKeepsLiteralSegments(t *testing.T) {
	got := EndpointTemplate("GET", "/api/users/recent")
	if got != "GET /api/users/recent" {
		t.Errorf("got %q", got)
	}
}

func TestStatusSplitBothStatuses(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 403, `{"error":"forbidden"}`),
		ex("alice", "GET", "/api/orders/1044", 404, `{"error":"not_found"}`),
	})
	if len(got) != 1 {
		t.Fatalf("want 1 analysis, got %d", len(got))
	}
	a := got[0]
	if !a.StatusSplit {
		t.Errorf("StatusSplit = false, want true")
	}
	if a.Verdict != VerdictStatusSplit {
		t.Errorf("verdict = %q, want %q", a.Verdict, VerdictStatusSplit)
	}
	if a.ErrorCount != 2 || a.Statuses[403] != 1 || a.Statuses[404] != 1 {
		t.Errorf("counts wrong: %+v", a.Statuses)
	}
}

func TestCrossClassSplitIdenticalBodies(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 403, `{"error":"not_found"}`),
		ex("alice", "GET", "/api/orders/1044", 404, `{"error":"not_found"}`),
	})
	if got[0].CrossClassSplit {
		t.Errorf("CrossClassSplit = true for identical bodies, want false")
	}
	if !strings.Contains(got[0].Detail(), "collapsing the statuses") {
		t.Errorf("detail should note the fix path, got: %s", got[0].Detail())
	}
}

func TestCrossClassSplitDifferentBodies(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 403, `{"error":"forbidden"}`),
		ex("alice", "GET", "/api/orders/1044", 404, `{"error":"not_found"}`),
	})
	if !got[0].CrossClassSplit {
		t.Errorf("CrossClassSplit = false for different bodies, want true")
	}
}

func TestNoSplitObservedSingleBody(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 404, `{"error":"not_found"}`),
		ex("bob", "GET", "/api/orders/1044", 404, `{"error":"not_found"}`),
	})
	a := got[0]
	if a.Verdict != VerdictNoSplit {
		t.Errorf("verdict = %q, want %q", a.Verdict, VerdictNoSplit)
	}
	if a.StatusSplit || a.BodySplit {
		t.Errorf("no split flags expected, got status=%v body=%v", a.StatusSplit, a.BodySplit)
	}
	if len(a.Identities) != 2 {
		t.Errorf("identities = %v, want alice+bob", a.Identities)
	}
}

func TestBodySplitWithinOneClass(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 404, `{"error":"not_found"}`),
		ex("alice", "GET", "/api/orders/1044", 404, `{"error":"no_such_order"}`),
	})
	a := got[0]
	if !a.BodySplit || a.Verdict != VerdictBodySplit {
		t.Errorf("BodySplit=%v verdict=%q, want body_split", a.BodySplit, a.Verdict)
	}
}

func TestNormalisedBodiesDoNotSplit(t *testing.T) {
	// Same error text, different timestamps: the differ's
	// normalisation must collapse them, or every API with a
	// clock would flag a body split.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 404, `{"error":"not_found","at":"2026-12-07T10:00:00Z"}`),
		ex("alice", "GET", "/api/orders/1044", 404, `{"error":"not_found","at":"2026-12-07T10:05:31Z"}`),
	})
	a := got[0]
	if a.BodySplit || a.Verdict != VerdictNoSplit {
		t.Errorf("BodySplit=%v verdict=%q, want no_split_observed (timestamps must normalise away)", a.BodySplit, a.Verdict)
	}
}

func TestSingleErrorIsInconclusive(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 404, `{"error":"not_found"}`),
	})
	if got[0].Verdict != VerdictInconclusive {
		t.Errorf("verdict = %q, want inconclusive", got[0].Verdict)
	}
}

func TestNonOracleStatusesIgnored(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1043", 200, `{"id":1043}`),
		ex("alice", "GET", "/api/orders/1043", 401, `{"error":"unauthorized"}`),
		ex("alice", "GET", "/api/orders/1043", 405, `{"error":"method_not_allowed"}`),
	})
	if len(got) != 0 {
		t.Errorf("want no analyses for 200/401/405, got %d", len(got))
	}
}

func TestEmptyInput(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("want no analyses, got %d", len(got))
	}
}

func TestTemplatesGroupedAndSorted(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/zebra/1", 404, "nf"),
		ex("alice", "GET", "/api/alpha/1", 404, "nf"),
		ex("alice", "GET", "/api/alpha/2", 404, "nf"),
	})
	if len(got) != 2 {
		t.Fatalf("want 2 templates, got %d", len(got))
	}
	if got[0].Template != "GET /api/alpha/{id}" || got[1].Template != "GET /api/zebra/{id}" {
		t.Errorf("templates not sorted: %q, %q", got[0].Template, got[1].Template)
	}
	if got[0].ErrorCount != 2 {
		t.Errorf("alpha error count = %d, want 2", got[0].ErrorCount)
	}
}

func TestDetailMentionsVerdict(t *testing.T) {
	for _, tc := range []struct {
		exchanges []models.Exchange
		want      string
	}{
		{[]models.Exchange{ex("a", "GET", "/x/1", 403, "f"), ex("a", "GET", "/x/2", 404, "n")}, "maps which IDs exist"},
		{[]models.Exchange{ex("a", "GET", "/x/1", 404, "n"), ex("a", "GET", "/x/2", 404, "m")}, "body channel"},
		{[]models.Exchange{ex("a", "GET", "/x/1", 404, "n")}, "too few"},
	} {
		got := Analyze(tc.exchanges)
		if !strings.Contains(got[0].Detail(), tc.want) {
			t.Errorf("detail %q should contain %q", got[0].Detail(), tc.want)
		}
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 400)
	for i := 0; i < 200; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", "/api/orders/1043", 404, `{"error":"not_found"}`),
			ex("bob", "GET", "/api/orders/1044", 403, `{"error":"forbidden"}`))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
