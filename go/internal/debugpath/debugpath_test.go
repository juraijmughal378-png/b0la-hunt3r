package debugpath

import (
	"reflect"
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
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestServedVerdict(t *testing.T) {
	for _, status := range []int{200, 201, 204, 299} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/actuator/health", status),
		}))
		if e.Verdict != VerdictServed {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
		if e.Method != "GET" || e.Endpoint != "https://api.example.test/actuator/health" ||
			e.Kind != KindActuator || e.Hits != 1 {
			t.Fatalf("entry = %+v", e)
		}
	}
	// A serve outranks a refusal for another identity; the
	// refusal stays visible in Statuses.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator/env", 200),
		ex("bob", "GET", "https://api.example.test/actuator/env", 403),
	}))
	if e.Verdict != VerdictServed {
		t.Fatalf("mixed verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Statuses, []int{200, 403}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("entry = %+v", e)
	}
	if !strings.Contains(e.Detail(), "signal only") {
		t.Fatalf("detail must stay a signal, not a finding: %s", e.Detail())
	}
}

func TestRefusedOnlyVerdict(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/metrics", 401),
		ex("bob", "GET", "https://api.example.test/metrics", 403),
		ex("bob", "GET", "https://api.example.test/metrics", 403),
	}))
	if e.Verdict != VerdictRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Hits != 3 || !reflect.DeepEqual(e.Statuses, []int{401, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestInconclusiveVerdict(t *testing.T) {
	for _, status := range []int{0, 101, 301, 302, 400, 404, 405, 500} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/swagger", status),
		}))
		if e.Verdict != VerdictInconclusive {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
	// A refusal mixed with another failure is not "401/403 only".
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/swagger", 403),
		ex("alice", "GET", "https://api.example.test/swagger", 404),
	}))
	if e.Verdict != VerdictInconclusive {
		t.Fatalf("mixed verdict = %s", e.Verdict)
	}
}

func TestEveryKind(t *testing.T) {
	cases := []struct{ path, kind string }{
		{"/actuator", KindActuator},
		{"/metrics", KindMetrics},
		{"/env", KindEnv},
		{"/heapdump", KindHeapdump},
		{"/threaddump", KindThreaddump},
		{"/swagger", KindSwagger},
		{"/openapi", KindOpenAPI},
		{"/api-docs", KindAPIDocs},
		{"/graphiql", KindGraphiQL},
		{"/debug", KindDebug},
		{"/trace", KindTrace},
		{"/pprof", KindPprof},
		{"/.git/config", KindGit},
		{"/.env", KindDotEnv},
		{"/backup", KindBackup},
		{"/phpinfo", KindPHPInfo},
		{"/server-status", KindServerStatus},
		{"/console", KindConsole},
		{"/elmah", KindElmah},
		{"/diagnostics", KindDiagnostics},
		// Nested under a normal prefix still counts.
		{"/api/v1/diagnostics/health", KindDiagnostics},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+tc.path, 200),
		}))
		if e.Kind != tc.kind {
			t.Fatalf("path %s kind = %s, want %s", tc.path, e.Kind, tc.kind)
		}
		if e.Verdict != VerdictServed {
			t.Fatalf("path %s verdict = %s", tc.path, e.Verdict)
		}
		seen[e.Kind] = true
	}
	if len(seen) != 20 {
		t.Fatalf("want 20 distinct kinds, got %d: %v", len(seen), seen)
	}
}

func TestExtensionAndCaseForms(t *testing.T) {
	cases := []struct{ path, kind string }{
		{"/phpinfo.php", KindPHPInfo},
		{"/openapi.json", KindOpenAPI},
		{"/swagger.yaml", KindSwagger},
		{"/backup.zip", KindBackup},
		{"/elmah.axd", KindElmah},
		{"/.env.local", KindDotEnv},
		{"/ACTUATOR/Health", KindActuator},
		{"/GraphiQL", KindGraphiQL},
		{"/%2eenv", KindDotEnv},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+tc.path, 200),
		}))
		if e.Kind != tc.kind {
			t.Fatalf("path %s kind = %s, want %s", tc.path, e.Kind, tc.kind)
		}
	}
}

func TestFirstDebugSegmentNamesKind(t *testing.T) {
	for path, kind := range map[string]string{
		"/actuator/env":        KindActuator,
		"/debug/pprof":         KindDebug,
		"/api/swagger/metrics": KindSwagger,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+path, 200),
		}))
		if e.Kind != kind {
			t.Fatalf("path %s kind = %s, want %s", path, e.Kind, kind)
		}
	}
}

func TestNormalPathsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/api/users", 200),
		ex("alice", "GET", "https://api.example.test/environmental", 200),
		ex("alice", "GET", "https://api.example.test/debugger", 200),
		ex("alice", "GET", "https://api.example.test/metrics2", 200),
		ex("alice", "GET", "https://api.example.test/trace-id", 200),
		ex("alice", "GET", "https://api.example.test/.gitignore", 200),
		ex("alice", "GET", "https://api.example.test/backup-policy", 200),
		ex("alice", "GET", "https://api.example.test/api-docs2", 200),
		ex("alice", "GET", "https://api.example.test/consoleX", 200),
		// Debug words in the query or fragment are not path segments.
		ex("alice", "GET", "https://api.example.test/api/users?next=/actuator&debug=true", 200),
		ex("alice", "GET", "https://api.example.test/api/users#/swagger", 200),
		// Host alone naming a debug word is not a path segment.
		ex("alice", "GET", "https://metrics.example.test/api/users", 200),
		ex("alice", "GET", "ftp://api.example.test/actuator", 200),
		ex("alice", "GET", "/actuator", 200), // relative: no scheme/host to group by
		ex("alice", "GET", "://not a url", 200),
		ex("alice", "GET", "", 0),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGroupingAndDedup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "get", "https://API.example.test/actuator/42?token=aaa", 200),
		ex("alice", "GET", "https://api.example.test/actuator/7?token=bbb", 403),
		ex("alice", "GET", "https://api.example.test/actuator/550e8400-e29b-41d4-a716-446655440000/", 200),
		ex("bob", "GET", "https://api.example.test/actuator/42", 200),
		// A different method on the same endpoint is its own row.
		ex("alice", "POST", "https://api.example.test/actuator/42", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0] // served sorts before refused
	if e.Method != "GET" || e.Endpoint != "https://api.example.test/actuator/{id}" ||
		e.Kind != KindActuator || e.Hits != 4 || e.Verdict != VerdictServed {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
	if entries[1].Method != "POST" || entries[1].Verdict != VerdictRefused || entries[1].Hits != 1 {
		t.Fatalf("post entry = %+v", entries[1])
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/metrics", 403),  // refused
		ex("alice", "GET", "https://api.example.test/swagger", 404),  // inconclusive
		ex("alice", "GET", "https://api.example.test/actuator", 200), // served
		ex("alice", "GET", "https://api.example.test/.env", 200),     // served, earlier endpoint
		ex("alice", "POST", "https://api.example.test/.env", 200),    // served, same endpoint, later method
		ex("alice", "GET", "https://api.example.test/diagnostics", 500),
	})
	want := []struct{ verdict, method, endpoint string }{
		{VerdictServed, "GET", "https://api.example.test/.env"},
		{VerdictServed, "POST", "https://api.example.test/.env"},
		{VerdictServed, "GET", "https://api.example.test/actuator"},
		{VerdictInconclusive, "GET", "https://api.example.test/diagnostics"},
		{VerdictInconclusive, "GET", "https://api.example.test/swagger"},
		{VerdictRefused, "GET", "https://api.example.test/metrics"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Method != w.method ||
			entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s %s, want %s %s %s",
				i, entries[i].Verdict, entries[i].Method, entries[i].Endpoint,
				w.verdict, w.method, w.endpoint)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailValueFreeForEveryVerdict(t *testing.T) {
	const secret = "never-print-me-98765"
	served := ex("alice", "GET", "https://alice:"+secret+"@api.example.test/.env?token="+secret, 200)
	served.RequestBody = `{"password":"` + secret + `"}`
	served.ResponseBody = "DB_PASSWORD=" + secret
	entries := Analyze([]models.Exchange{
		served,
		ex("alice", "GET", "https://api.example.test/swagger?api_key="+secret, 404),
		ex("alice", "GET", "https://api.example.test/metrics?token="+secret, 403),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" || !strings.Contains(e.Detail(), e.Kind) {
			t.Fatalf("detail should name the kind: %s", e.Detail())
		}
	}
	for _, verdict := range []string{VerdictServed, VerdictInconclusive, VerdictRefused} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}

func TestInputsNotMutated(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "get", "https://api.example.test/actuator?token=aaa", 403),
		ex("alice", "GET", "https://api.example.test/api/users", 200),
	}
	original := append([]models.Exchange(nil), input...)
	_ = Analyze(input)
	if !reflect.DeepEqual(input, original) {
		t.Fatalf("input mutated: %+v", input)
	}
}
