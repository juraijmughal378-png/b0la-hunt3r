package loginthrottle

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

func exBody(identity, method, url string, status int, responseBody string) models.Exchange {
	e := ex(identity, method, url, status)
	e.ResponseBody = responseBody
	return e
}

// failures builds n failed attempts by one identity.
func failures(identity string, n, status int) []models.Exchange {
	out := make([]models.Exchange, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ex(identity, "POST", "https://api.example.test/login", status))
	}
	return out
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestNoThrottleObserved(t *testing.T) {
	e := only(t, Analyze(failures("alice", 8, 401)))
	if e.Verdict != VerdictNoThrottleObserved {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Method != "POST" || e.Endpoint != "https://api.example.test/login" ||
		e.Hits != 8 || e.Throttled != 0 || e.TotalFailures() != 8 {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Failures, map[string]int{"alice": 8}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.Statuses, []int{401}) {
		t.Fatalf("entry = %+v", e)
	}
	if !strings.Contains(e.Detail(), "signal only") {
		t.Fatalf("detail must stay a signal, not a finding: %s", e.Detail())
	}
}

func TestFailureThresholdBoundary7vs8(t *testing.T) {
	seven := only(t, Analyze(failures("alice", 7, 403)))
	if seven.Verdict != VerdictFewFailures || seven.TotalFailures() != 7 {
		t.Fatalf("7 failures entry = %+v", seven)
	}
	eight := only(t, Analyze(failures("alice", 8, 403)))
	if eight.Verdict != VerdictNoThrottleObserved || eight.TotalFailures() != 8 {
		t.Fatalf("8 failures entry = %+v", eight)
	}
	if FailureThreshold != 8 {
		t.Fatalf("FailureThreshold = %d", FailureThreshold)
	}
}

func TestFewFailures(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test/login", 403),
		ex("bob", "POST", "https://api.example.test/login", 200),
	}))
	if e.Verdict != VerdictFewFailures {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	// Only identities that failed appear in Failures; bob
	// is still an identity that hit the endpoint.
	if !reflect.DeepEqual(e.Failures, map[string]int{"alice": 2}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 401, 403}) ||
		e.Hits != 3 || e.TotalFailures() != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestFailuresCountedPerIdentityAndTotal(t *testing.T) {
	exchanges := append(failures("alice", 5, 401), failures("bob", 3, 403)...)
	e := only(t, Analyze(exchanges))
	// The threshold is on the group total: 5 + 3 = 8.
	if e.Verdict != VerdictNoThrottleObserved {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Failures, map[string]int{"alice": 5, "bob": 3}) ||
		e.TotalFailures() != 8 {
		t.Fatalf("failures = %v total = %d", e.Failures, e.TotalFailures())
	}
	if detail := e.Detail(); !strings.Contains(detail, "alice=5") ||
		!strings.Contains(detail, "bob=3") {
		t.Fatalf("detail should break failures down per identity: %s", detail)
	}
}

func TestThrottleObserved429(t *testing.T) {
	exchanges := append(failures("alice", 3, 401),
		ex("alice", "POST", "https://api.example.test/login", 429))
	e := only(t, Analyze(exchanges))
	if e.Verdict != VerdictThrottleObserved || e.Throttled != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if e.TotalFailures() != 3 || e.Hits != 4 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestThrottleObservedOutranksManyFailures(t *testing.T) {
	exchanges := append(failures("alice", 12, 401),
		ex("alice", "POST", "https://api.example.test/login", 429))
	e := only(t, Analyze(exchanges))
	if e.Verdict != VerdictThrottleObserved {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestLockoutBodyDetection(t *testing.T) {
	for _, body := range []string{
		`{"error":"account locked"}`,
		`{"error":"Account LOCKED for 15 minutes"}`,
		"Too many attempts, try again later",
		`{"error":"too many failed logins"}`,
		"Rate limit exceeded",
		`{"error":"RATE LIMIT: slow down"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", 403, body),
		}))
		if e.Verdict != VerdictThrottleObserved || e.Throttled != 1 {
			t.Fatalf("body %q entry = %+v", body, e)
		}
		// A 403 lockout is both a failure and throttled.
		if e.TotalFailures() != 1 {
			t.Fatalf("body %q failures = %d", body, e.TotalFailures())
		}
	}
}

func TestLockoutBodyOnOtherStatuses(t *testing.T) {
	// The phrase marks the response whatever the status;
	// a 429 with a lockout body still counts once.
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://api.example.test/login", 429, "account locked"),
		exBody("alice", "POST", "https://api.example.test/login", 400, "too many requests"),
	}))
	if e.Verdict != VerdictThrottleObserved || e.Throttled != 2 || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
	if e.TotalFailures() != 0 {
		t.Fatalf("failures = %d", e.TotalFailures())
	}
}

func TestRequestBodyNeverCountsAsLockout(t *testing.T) {
	e := ex("alice", "POST", "https://api.example.test/login", 401)
	e.RequestBody = `{"username":"alice","password":"locked too many rate limit"}`
	entry := only(t, Analyze([]models.Exchange{e}))
	if entry.Verdict != VerdictFewFailures || entry.Throttled != 0 {
		t.Fatalf("entry = %+v", entry)
	}
}

func TestLoginServedOnly2xx(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 200),
		ex("bob", "POST", "https://api.example.test/login", 204),
	}))
	if e.Verdict != VerdictLoginServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Failures == nil || len(e.Failures) != 0 || e.TotalFailures() != 0 ||
		e.Throttled != 0 || e.Hits != 2 ||
		!reflect.DeepEqual(e.Statuses, []int{200, 204}) {
		t.Fatalf("entry = %+v", e)
	}
	// One failure breaks "only 2xx".
	mixed := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 200),
		ex("alice", "POST", "https://api.example.test/login", 401),
	}))
	if mixed.Verdict != VerdictFewFailures {
		t.Fatalf("mixed verdict = %s", mixed.Verdict)
	}
}

func TestInconclusiveStatuses(t *testing.T) {
	for _, status := range []int{0, 302, 400, 404, 500} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/login", status),
		}))
		if e.Verdict != VerdictInconclusive {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
	// A serve mixed with a non-failure error is neither
	// login_served nor few_failures.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 200),
		ex("alice", "POST", "https://api.example.test/login", 500),
	}))
	if e.Verdict != VerdictInconclusive {
		t.Fatalf("mixed verdict = %s", e.Verdict)
	}
}

func TestAuthEndpointShapes(t *testing.T) {
	for _, path := range []string{
		"/login", "/api/login", "/login/2fa", "/LOGIN",
		"/signin", "/auth/signin",
		"/auth/token", "/api/auth/token", "/auth/token/refresh",
		"/oauth/token", "/OAUTH/TOKEN",
		"/session", "/api/session/new",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test"+path, 200),
		}))
		if e.Verdict != VerdictLoginServed {
			t.Fatalf("path %s verdict = %s", path, e.Verdict)
		}
	}
}

func TestNonLoginTrafficIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/42", 401),
		ex("alice", "POST", "https://api.example.test/auth", 401),  // pair half alone
		ex("alice", "POST", "https://api.example.test/oauth", 401), // pair half alone
		ex("alice", "POST", "https://api.example.test/token", 401), // pair half alone
		ex("alice", "POST", "https://api.example.test/oauth2/token", 401),
		ex("alice", "POST", "https://api.example.test/sessions", 401), // substring only
		ex("alice", "POST", "https://api.example.test/login-history", 401),
		ex("alice", "POST", "https://api.example.test/logout", 401),
		ex("alice", "POST", "ftp://api.example.test/login", 401), // other scheme
		ex("alice", "POST", "://not a url", 401),                 // malformed
		ex("alice", "POST", "", 401),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "post", "https://API.example.test/login/42?next=/home", 401),
		ex("alice", "POST", "https://api.example.test/LOGIN/7", 403),
		ex("alice", "POST", "https://api.example.test/login/550e8400-e29b-41d4-a716-446655440000/", 401),
		ex("bob", "POST", "https://api.example.test/login/42", 401),
	}))
	if e.Method != "POST" || e.Endpoint != "https://api.example.test/login/{id}" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Hits != 4 || e.TotalFailures() != 4 || e.Verdict != VerdictFewFailures {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Failures, map[string]int{"alice": 2, "bob": 2}) ||
		!reflect.DeepEqual(e.Statuses, []int{401, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestGroupingSplitsByMethodAndEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/login", 200),
		ex("alice", "POST", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test/signin", 401),
		ex("alice", "POST", "http://api.example.test/login", 401),
		ex("alice", "POST", "/login", 401), // relative recording
	})
	if len(entries) != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Method+" "+e.Endpoint] = true
	}
	for _, want := range []string{
		"GET https://api.example.test/login",
		"POST https://api.example.test/login",
		"POST https://api.example.test/signin",
		"POST http://api.example.test/login",
		"POST /login",
	} {
		if !seen[want] {
			t.Fatalf("missing group %q in %+v", want, entries)
		}
	}
}

func TestSortOrder(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "https://z.example.test/login", 200), // login_served
		ex("alice", "POST", "https://y.example.test/login", 429), // throttle_observed
		ex("alice", "POST", "https://x.example.test/login", 500), // inconclusive
		ex("alice", "POST", "https://w.example.test/login", 401), // few_failures
	}
	exchanges = append(exchanges, failures("alice", 8, 401)...) // no_throttle_observed
	// A second no_throttle endpoint, earlier in endpoint order.
	for i := 0; i < 8; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://a.example.test/login", 401))
	}
	entries := Analyze(exchanges)
	want := []struct{ verdict, endpoint string }{
		{VerdictNoThrottleObserved, "https://a.example.test/login"},
		{VerdictNoThrottleObserved, "https://api.example.test/login"},
		{VerdictFewFailures, "https://w.example.test/login"},
		{VerdictInconclusive, "https://x.example.test/login"},
		{VerdictThrottleObserved, "https://y.example.test/login"},
		{VerdictLoginServed, "https://z.example.test/login"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Endpoint, w.verdict, w.endpoint)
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
	mk := func(url string, status int) models.Exchange {
		e := ex("alice", "POST", url+"?password="+secret, status)
		e.RequestBody = `{"username":"alice","password":"` + secret + `"}`
		e.ResponseBody = `{"detail":"` + secret + `"}`
		return e
	}
	exchanges := []models.Exchange{
		mk("https://alice:"+secret+"@a.example.test/login", 401), // few_failures
		mk("https://b.example.test/login", 500),                  // inconclusive
		mk("https://c.example.test/login", 429),                  // throttle_observed
		mk("https://d.example.test/login", 200),                  // login_served
	}
	for i := 0; i < 8; i++ {
		exchanges = append(exchanges, mk("https://e.example.test/login", 401))
	}
	entries := Analyze(exchanges)
	if len(entries) != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) ||
			strings.Contains(e.Endpoint, "password") {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
	for _, verdict := range []string{
		VerdictNoThrottleObserved, VerdictFewFailures, VerdictInconclusive,
		VerdictThrottleObserved, VerdictLoginServed,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}

func TestAnalyzeDoesNotMutateInput(t *testing.T) {
	exchanges := append(failures("alice", 2, 401),
		exBody("bob", "POST", "https://api.example.test/login", 429, "locked"))
	before := make([]models.Exchange, len(exchanges))
	copy(before, exchanges)
	Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("input mutated: %+v", exchanges)
	}
}
