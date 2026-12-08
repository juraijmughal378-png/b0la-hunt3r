package shadow

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func parseSpec(t *testing.T, text string) map[string]any {
	t.Helper()
	var spec map[string]any
	if err := json.Unmarshal([]byte(text), &spec); err != nil {
		t.Fatalf("spec does not parse: %v", err)
	}
	return spec
}

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  "{}",
	}
}

const baseSpec = `{
  "openapi": "3.0.0",
  "info": {"title": "t", "version": "1"},
  "paths": {
    "/api/documents/{id}": {
      "get": {"operationId": "getDocument", "responses": {"200": {"description": "ok"}}},
      "put": {"operationId": "putDocument", "responses": {"200": {"description": "ok"}}}
    },
    "/api/orders/{id}": {
      "get": {"operationId": "getOrder", "responses": {"200": {"description": "ok"}}}
    }
  }
}`

func TestShadowRouteOpen(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "GET", "http://lab/api/admin/users", 200),
	})
	if len(report.Shadow) != 1 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	route := report.Shadow[0]
	if route.Verdict != VerdictShadowOpen || route.Template != "/api/admin/users" {
		t.Fatalf("route = %+v", route)
	}
	if report.MatchedExchanges != 1 || report.Exchanges != 2 {
		t.Fatalf("counts = %+v", report)
	}
}

func TestShadowRouteRefused(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("bob", "DELETE", "http://lab/api/legacy/4", 403),
		ex("bob", "DELETE", "http://lab/api/legacy/5", 200),
	})
	if len(report.Shadow) != 1 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	route := report.Shadow[0]
	if route.Verdict != VerdictShadowRefused || route.Hits != 2 || !route.HasObjectID {
		t.Fatalf("route = %+v", route)
	}
}

func TestShadowRouteInconclusive(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "POST", "http://lab/api/import", 500),
	})
	if len(report.Shadow) != 1 || report.Shadow[0].Verdict != VerdictShadowInconclusive {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
}

func TestZombieOperations(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
	})
	if report.SpecOperations != 3 || report.ExercisedOps != 1 {
		t.Fatalf("counts = %+v", report)
	}
	if len(report.Zombie) != 2 {
		t.Fatalf("zombie = %+v", report.Zombie)
	}
	for _, z := range report.Zombie {
		if z.Verdict != VerdictZombie {
			t.Fatalf("zombie verdict = %s", z.Verdict)
		}
	}
}

func TestMethodMismatchIsShadow(t *testing.T) {
	// DELETE on a declared GET/PUT path is undeclared traffic.
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("bob", "DELETE", "http://lab/api/documents/9", 204),
	})
	if len(report.Shadow) != 1 || report.Shadow[0].Method != "DELETE" {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
}

func TestIDSegmentsCollapse(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users/1", 200),
		ex("alice", "GET", "http://lab/api/admin/users/2", 200),
		ex("bob", "GET", "http://lab/api/admin/users/550e8400-e29b-41d4-a716-446655440000", 200),
	})
	if len(report.Shadow) != 1 || report.Shadow[0].Hits != 3 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	if report.Shadow[0].Template != "/api/admin/users/{id}" {
		t.Fatalf("template = %s", report.Shadow[0].Template)
	}
	if strings.Join(report.Shadow[0].Identities, ",") != "alice,bob" {
		t.Fatalf("identities = %v", report.Shadow[0].Identities)
	}
}

func TestNoDrift(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
		ex("bob", "GET", "http://lab/api/orders/3", 200),
	})
	if len(report.Shadow) != 0 || len(report.Zombie) != 0 {
		t.Fatalf("report = %+v", report)
	}
	if report.MatchedExchanges != 3 {
		t.Fatalf("matched = %d", report.MatchedExchanges)
	}
}

func TestEmptyRecordingsAllZombie(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), nil)
	if len(report.Zombie) != 3 || len(report.Shadow) != 0 {
		t.Fatalf("report = %+v", report)
	}
}

func TestSeveritySort(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "http://lab/api/zzz", 403),
		ex("alice", "GET", "http://lab/api/aaa", 500),
		ex("alice", "GET", "http://lab/api/mmm", 200),
	})
	want := []string{VerdictShadowOpen, VerdictShadowInconclusive, VerdictShadowRefused}
	if len(report.Shadow) != len(want) {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	for i, verdict := range want {
		if report.Shadow[i].Verdict != verdict {
			t.Fatalf("shadow[%d].Verdict = %s, want %s", i, report.Shadow[i].Verdict, verdict)
		}
	}
}

func TestDetailMentionsSpec(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("bob", "GET", "http://lab/api/admin/users", 200),
	})
	if !strings.Contains(report.Shadow[0].Detail(), "not declared in the spec") {
		t.Fatalf("detail = %q", report.Shadow[0].Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	var spec map[string]any
	if err := json.Unmarshal([]byte(baseSpec), &spec); err != nil {
		b.Fatal(err)
	}
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/documents/"+id, 200),
			ex("bob", "GET", "http://lab/api/admin/users/"+id, 200),
			ex("alice", "PUT", "http://lab/api/documents/"+id, 200),
			ex("bob", "DELETE", "http://lab/api/legacy/"+id, 403),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(spec, exchanges)
	}
}
