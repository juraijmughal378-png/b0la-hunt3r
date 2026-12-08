package adminpath

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  "{}",
	}
}

func only(t *testing.T, routes []Route) Route {
	t.Helper()
	if len(routes) != 1 {
		t.Fatalf("want 1 route, got %d: %+v", len(routes), routes)
	}
	return routes[0]
}

func TestPrivilegedRouteOpen(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users", 200),
		ex("alice", "GET", "http://lab/api/users/me", 200),
	}))
	if r.Verdict != VerdictOpen || r.Segment != "admin" || r.Template != "/api/admin/users" {
		t.Fatalf("route = %+v", r)
	}
}

func TestPrivilegedRouteRefused(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("bob", "DELETE", "http://lab/api/admin/users/4", 403),
		ex("alice", "GET", "http://lab/api/admin/users/4", 200),
	}))
	if r.Verdict != VerdictRefused || r.Refusals != 1 || r.Successes != 1 {
		t.Fatalf("route = %+v", r)
	}
	if r.Template != "/api/admin/users/{id}" {
		t.Fatalf("template = %s", r.Template)
	}
}

func TestValidationFailureIsNotRefusal(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/internal/invites", 400),
	}))
	if r.Verdict != VerdictInconclusive || r.ValidationFailures != 1 || r.Refusals != 0 {
		t.Fatalf("route = %+v", r)
	}
}

func TestWriteSuccessesCounted(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/admin/invites", 201),
		ex("bob", "GET", "http://lab/api/admin/invites", 200),
	}))
	if r.WriteSuccesses != 1 || r.Successes != 2 {
		t.Fatalf("route = %+v", r)
	}
	if strings.Join(r.Methods, ",") != "GET,POST" {
		t.Fatalf("methods = %v", r.Methods)
	}
}

func TestSegmentVariants(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/internal/metrics", 200),
		ex("alice", "GET", "http://lab/api/manage/settings", 200),
		ex("alice", "GET", "http://lab/ops/health", 200),
		ex("alice", "GET", "http://lab/api/console/dashboard", 200),
		ex("alice", "GET", "http://lab/api/users", 200),
	})
	if len(routes) != 4 {
		t.Fatalf("routes = %+v", routes)
	}
}

func TestCaseInsensitiveSegment(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/Admin/users", 200),
	}))
	if r.Segment != "admin" {
		t.Fatalf("segment = %s", r.Segment)
	}
}

func TestNoPrivilegedRoutes(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
	})
	if len(routes) != 0 {
		t.Fatalf("routes = %+v", routes)
	}
}

func TestSeveritySort(t *testing.T) {
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/zzz", 403),
		ex("alice", "GET", "http://lab/api/admin/aaa", 500),
		ex("alice", "GET", "http://lab/api/admin/mmm", 200),
	})
	want := []string{VerdictOpen, VerdictInconclusive, VerdictRefused}
	if len(routes) != len(want) {
		t.Fatalf("routes = %+v", routes)
	}
	for i, verdict := range want {
		if routes[i].Verdict != verdict {
			t.Fatalf("routes[%d].Verdict = %s, want %s", i, routes[i].Verdict, verdict)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if routes := Analyze(nil); len(routes) != 0 {
		t.Fatalf("routes = %+v", routes)
	}
}

func TestDetailMentionsRoleGap(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users", 200),
	}))
	if !strings.Contains(r.Detail(), "privileged segment") {
		t.Fatalf("detail = %q", r.Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/admin/users/"+id, 200),
			ex("bob", "DELETE", "http://lab/api/admin/users/"+id, 403),
			ex("alice", "GET", "http://lab/api/documents/"+id, 200),
			ex("alice", "GET", "http://lab/internal/metrics", 200),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
