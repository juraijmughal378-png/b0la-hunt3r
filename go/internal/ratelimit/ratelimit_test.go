package ratelimit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// captured is a response-header set with capture on and
// no rate-limit header: presence of the slice is what
// makes header absence judgeable.
func captured() []models.HeaderRecord {
	return []models.HeaderRecord{{Name: "content-type", Present: true, Value: "application/json"}}
}

func withHeader(name string) []models.HeaderRecord {
	return append(captured(), models.HeaderRecord{Name: name, Present: true})
}

func ex(identity, method, url string, status int, body string, headers []models.HeaderRecord) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, ResponseBody: body, ResponseHeaders: headers}
}

// served builds n served hits on one endpoint.
func served(n int, method, url string, headers []models.HeaderRecord) []models.Exchange {
	out := make([]models.Exchange, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ex("alice", method, url, 200, `{"ok":true}`, headers))
	}
	return out
}

func verdicts(entries []Entry) map[string]Entry {
	seen := map[string]Entry{}
	for _, e := range entries {
		seen[e.Verdict] = e
	}
	return seen
}

func TestNoEvidenceManyHitsBoundary(t *testing.T) {
	url := "https://api.example.test/v1/otp/verify"
	// 19 served: below threshold, nothing emitted.
	if out := Analyze(served(19, "POST", url, captured())); len(out) != 0 {
		t.Fatalf("19 served must not flag: %+v", out)
	}
	// 20 served, headers captured, zero evidence: LOUD.
	out := Analyze(served(20, "POST", url, captured()))
	if len(out) != 1 {
		t.Fatalf("20 served entries=%+v", out)
	}
	e := out[0]
	if e.Verdict != VerdictNoEvidenceManyHits || !e.Loud {
		t.Fatalf("verdict/loud wrong: %+v", e)
	}
	if e.Template != "/v1/otp/verify" || e.Method != "POST" ||
		e.Hits != 20 || e.Served != 20 || e.Throttled != 0 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" ||
		len(e.Statuses) != 1 || e.Statuses[0] != 200 {
		t.Fatalf("identities/statuses wrong: %+v", e)
	}
	d := e.Detail()
	for _, want := range []string{"POST https://api.example.test/v1/otp/verify", "20 served", "no timestamps", "Retry-After"} {
		if !strings.Contains(d, want) {
			t.Fatalf("detail missing %q: %s", want, d)
		}
	}
}

func TestUnjudgeableWhenHeadersNeverCaptured(t *testing.T) {
	url := "https://api.example.test/v1/export"
	if out := Analyze(served(19, "GET", url, nil)); len(out) != 0 {
		t.Fatalf("19 served uncaptured must not flag: %+v", out)
	}
	out := Analyze(served(20, "GET", url, nil))
	if len(out) != 1 || out[0].Verdict != VerdictUnjudgeable || out[0].Loud {
		t.Fatalf("entries=%+v", out)
	}
	if !strings.Contains(out[0].Detail(), "never captured") {
		t.Fatalf("detail: %s", out[0].Detail())
	}
	// Captured on only some hits is enough to judge.
	mixed := append(served(19, "GET", url, nil),
		ex("alice", "GET", url, 200, `{}`, captured()))
	out = Analyze(mixed)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("some-captured must judge loud: %+v", out)
	}
	// Captured-empty (non-nil, no headers) also judges.
	out = Analyze(served(20, "GET", url, []models.HeaderRecord{}))
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("captured-empty must judge loud: %+v", out)
	}
}

func TestServedCountsOnly2xx(t *testing.T) {
	url := "https://api.example.test/v1/search"
	xs := served(19, "GET", url, captured())
	// Refusals and redirects do not pad the served count,
	// and carry no throttle evidence of their own.
	for _, status := range []int{301, 400, 401, 403, 404, 500} {
		xs = append(xs, ex("alice", "GET", url, status, `{"error":"no"}`, captured()))
	}
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("19 served + refusals must not flag: %+v", out)
	}
	xs = append(xs, ex("alice", "GET", url, 204, ``, captured())) // per-identity threshold (2026-12-12)
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("entries=%+v", out)
	}
	if out[0].Served != 20 || out[0].Hits != 26 {
		t.Fatalf("counts: %+v", out[0])
	}
	if strings.Join(out[0].Identities, ",") != "alice" {
		t.Fatalf("identities: %+v", out[0].Identities)
	}
	want := "204,301,400,401,403,404,500"
	// 200 also present.
	want = "200," + want
	if got := joinStatuses(out[0].Statuses); got != want {
		t.Fatalf("statuses %s want %s", got, want)
	}
}

func TestThrottleEvidenceSuppressesLoud(t *testing.T) {
	url := "https://api.example.test/v1/coupon/redeem"
	base := func() []models.Exchange { return served(25, "POST", url, captured()) }

	// A single 429 with guidance: throttle + headers, no loud.
	xs := append(base(), ex("alice", "POST", url, 429, ``, withHeader("retry-after")))
	seen := verdicts(Analyze(xs))
	if _, ok := seen[VerdictNoEvidenceManyHits]; ok {
		t.Fatalf("429 must suppress loud: %+v", seen)
	}
	if _, ok := seen[VerdictThrottleObserved]; !ok {
		t.Fatalf("guided 429 must observe throttle: %+v", seen)
	}
	if _, ok := seen[VerdictHeadersObserved]; !ok {
		t.Fatalf("retry-after must observe headers: %+v", seen)
	}
	if e := seen[VerdictThrottleObserved]; e.Throttled != 1 || e.Served != 25 || e.Hits != 26 {
		t.Fatalf("counts: %+v", e)
	}

	// RateLimit header on a served response alone suppresses.
	xs = served(25, "POST", url, withHeader("x-ratelimit-remaining"))
	seen = verdicts(Analyze(xs))
	if len(seen) != 1 {
		t.Fatalf("header-only evidence: %+v", seen)
	}
	if _, ok := seen[VerdictHeadersObserved]; !ok {
		t.Fatalf("want headers_observed only: %+v", seen)
	}

	// Body-phrase refusal (403) suppresses loud, earns no
	// verdict of its own.
	xs = append(base(), ex("alice", "POST", url, 403,
		`{"error":"Too many attempts, slow down"}`, captured()))
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("body evidence must suppress loud silently: %+v", out)
	}
}

func Test429WithoutRetryAfter(t *testing.T) {
	url := "https://api.example.test/v1/sms/send"
	xs := []models.Exchange{
		ex("alice", "POST", url, 200, `{}`, captured()),
		ex("alice", "POST", url, 429, `{"error":"slow down"}`, captured()),
	}
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != Verdict429WithoutRetryAfter || out[0].Loud {
		t.Fatalf("entries=%+v", out)
	}
	if !strings.Contains(out[0].Detail(), "cannot back off politely") {
		t.Fatalf("detail: %s", out[0].Detail())
	}
	// Body guidance on the 429 makes it guided, not unguided.
	xs[1].ResponseBody = `{"error":"rate limit exceeded"}`
	out = Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictThrottleObserved {
		t.Fatalf("body-guided 429: %+v", out)
	}
	// RateLimit header guidance likewise, plus headers verdict.
	xs[1].ResponseBody = ``
	xs[1].ResponseHeaders = withHeader("ratelimit-reset")
	seen := verdicts(Analyze(xs))
	if _, ok := seen[VerdictThrottleObserved]; !ok {
		t.Fatalf("header-guided 429: %+v", seen)
	}
	if _, ok := seen[Verdict429WithoutRetryAfter]; ok {
		t.Fatalf("guided 429 must not be unguided: %+v", seen)
	}
	// Bare 429, headers never captured: throttle observed,
	// guidance unjudgeable — not "without retry-after".
	xs[1].ResponseHeaders = nil
	xs[0].ResponseHeaders = nil
	out = Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictThrottleObserved {
		t.Fatalf("bare 429: %+v", out)
	}
	// Guided and unguided 429s coexist as separate verdicts.
	xs = []models.Exchange{
		ex("alice", "POST", url, 429, ``, captured()),
		ex("alice", "POST", url, 429, ``, withHeader("retry-after")),
	}
	seen = verdicts(Analyze(xs))
	for _, v := range []string{Verdict429WithoutRetryAfter, VerdictThrottleObserved, VerdictHeadersObserved} {
		if _, ok := seen[v]; !ok {
			t.Fatalf("missing %s in %+v", v, seen)
		}
	}
}

func TestRateHeaderNames(t *testing.T) {
	url := "https://api.example.test/v1/search"
	for _, name := range []string{
		"retry-after", "Retry-After", "RETRY-AFTER",
		"ratelimit", "ratelimit-limit", "ratelimit-remaining",
		"ratelimit-reset", "ratelimit-policy",
		"x-ratelimit", "x-ratelimit-limit",
		"x-rate-limit", "x-rate-limit-remaining",
		" retry-after ",
	} {
		out := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, `{}`, withHeader(name))})
		if len(out) != 1 || out[0].Verdict != VerdictHeadersObserved {
			t.Fatalf("header %q: %+v", name, out)
		}
	}
	for _, name := range []string{
		"x-retry-after", "retry-after-ms", "x-ratelimitx",
		"rate", "limit", "x-rate", "content-type",
	} {
		out := Analyze(served(20, "GET", url, withHeader(name)))
		if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
			t.Fatalf("non-rate header %q must not count: %+v", name, out)
		}
	}
	// Present=false is not evidence.
	headers := []models.HeaderRecord{{Name: "retry-after", Present: false}}
	out := Analyze(served(20, "GET", url, headers))
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("absent header must not count: %+v", out)
	}
	// A smuggled header value is never read or echoed.
	headers = []models.HeaderRecord{
		{Name: "retry-after", Present: true, Value: "SECRET-VALUE-123"}}
	out = Analyze([]models.Exchange{ex("alice", "GET", url, 429, ``, headers)})
	for _, e := range out {
		if strings.Contains(e.Detail(), "SECRET-VALUE-123") {
			t.Fatalf("header value leaked: %s", e.Detail())
		}
	}
}

func TestBodyPhrases(t *testing.T) {
	url := "https://api.example.test/v1/invite"
	for _, body := range []string{
		`too many requests`, `TOO MANY`, `Rate Limit exceeded`,
		`rate-limit`, `{"error":"rate_limited"}`, `rate limited`,
	} {
		xs := append(served(20, "POST", url, captured()),
			ex("alice", "POST", url, 403, body, captured()))
		if out := Analyze(xs); len(out) != 0 {
			t.Fatalf("body %q must suppress loud: %+v", body, out)
		}
	}
	// Near misses do not count, and body text never leaks.
	xs := append(served(20, "POST", url, captured()),
		ex("alice", "POST", url, 403, `too  many SECRET-BODY`, captured()))
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("near-miss body: %+v", out)
	}
	if strings.Contains(out[0].Detail(), "SECRET-BODY") {
		t.Fatalf("body leaked: %s", out[0].Detail())
	}
	// Request body is never read.
	xs = served(20, "POST", url, captured())
	xs[0].RequestBody = `{"note":"too many rate limit"}`
	if out := Analyze(xs); len(out) != 1 ||
		out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("request body must be ignored: %+v", out)
	}
}

func TestSensitiveTokens(t *testing.T) {
	sensitive := []string{
		"/v1/otp", "/v1/otp/verify", "/auth/verify",
		"/password/reset", "/forgot", "/export", "/exports",
		"/download", "/downloads/9", "/search", "/searches",
		"/invite", "/invites", "/coupon", "/coupons/redeem",
		"/redeem", "/upload", "/uploads", "/generate",
		"/inference", "/chat", "/completion", "/completions",
		"/sms", "/email/send", "/email-send", "/send-email",
		"/sendEmail", "/resend", "/oauth/token", "/tokens",
		"/OTP/Verify", "/send_email", "/otp.verify",
		"/OTPVerify", "/v1/%6ftp/verify", // percent-encoded o
	}
	for _, path := range sensitive {
		out := Analyze(served(20, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
			t.Fatalf("path %s must be sensitive: %+v", path, out)
		}
	}
	quiet := []string{
		"/v1/users", "/research", "/tokenizer", "/chatter",
		"/searching", "/exports-archive", // archive: exports token! see below
		"/email", "/sendemail", "/passwordreset",
		"/verifyx", "/otp2", "/v1/orders",
	}
	for _, path := range quiet {
		if path == "/exports-archive" {
			continue // tokenises to exports+archive: sensitive
		}
		out := Analyze(served(25, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 0 {
			t.Fatalf("path %s must not be sensitive: %+v", path, out)
		}
	}
	// Sensitive token in the query only does not count.
	out := Analyze(served(25, "GET",
		"https://api.example.test/v1/users?next=/otp/verify", captured()))
	if len(out) != 0 {
		t.Fatalf("query token must not count: %+v", out)
	}
}

func TestLoginSigninExcluded(t *testing.T) {
	for _, path := range []string{
		"/login", "/auth/login", "/signin", "/auth/signin",
		"/login/token", "/signin/otp/verify", "/Login",
		"/oauth/login/token",
	} {
		out := Analyze(served(25, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 0 {
			t.Fatalf("login path %s must be excluded: %+v", path, out)
		}
	}
	// login-history tokenises to login+history: excluded
	// too, stated plainly (token rule, not substring).
	out := Analyze(served(25, "GET",
		"https://api.example.test/login-history/search", captured()))
	if len(out) != 0 {
		t.Fatalf("login token anywhere excludes: %+v", out)
	}
}

func TestGroupingTemplateAndMethod(t *testing.T) {
	// IDs fold; sensitive segment case folds; one group.
	xs := []models.Exchange{}
	for i := 0; i < 10; i++ {
		xs = append(xs, ex("alice", "post",
			fmt.Sprintf("https://api.example.test/v1/users/%d/OTP/verify", 1000+i),
			200, `{}`, captured()))
		xs = append(xs, ex("alice", "POST",
			"https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111/otp/verify",
			200, `{}`, captured()))
	}
	out := Analyze(xs)
	if len(out) != 1 || out[0].Hits != 20 {
		t.Fatalf("grouping: %+v", out)
	}
	if out[0].Template != "/v1/users/{id}/otp/verify" {
		t.Fatalf("template: %s", out[0].Template)
	}
	if strings.Contains(out[0].Template, "11111111") ||
		strings.Contains(out[0].Detail(), "1000") {
		t.Fatalf("ID leaked: %+v", out[0])
	}
	// Method separates groups; 10+10 stays below threshold.
	xs = append(served(10, "GET", "https://api.example.test/search", captured()),
		served(10, "POST", "https://api.example.test/search", captured())...)
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("methods must not merge: %+v", out)
	}
	// Relative URL and empty method still inventory.
	out = Analyze(served(20, "", "/v1/export", captured()))
	if len(out) != 1 || out[0].Method != "" ||
		!strings.HasPrefix(out[0].Detail(), "/v1/export:") {
		t.Fatalf("relative/empty method: %+v", out)
	}
	// ObjectId segment folds.
	out = Analyze(served(20, "GET",
		"https://api.example.test/download/0123456789abcdef01234567", captured()))
	if len(out) != 1 || out[0].Template != "/download/{id}" {
		t.Fatalf("objectid template: %+v", out)
	}
}

func TestSortOrder(t *testing.T) {
	xs := []models.Exchange{}
	// Loud on /z-export sorts before quiet on /a-search.
	xs = append(xs, served(20, "GET", "https://api.example.test/z/export", captured())...)
	xs = append(xs, ex("alice", "GET", "https://api.example.test/a/search",
		200, `{}`, withHeader("ratelimit-limit")))
	// Same template, two methods, both quiet headers.
	xs = append(xs, ex("alice", "POST", "https://api.example.test/a/search",
		200, `{}`, withHeader("ratelimit-limit")))
	// Same template+method, two verdicts: alphabetical.
	xs = append(xs,
		ex("alice", "POST", "https://api.example.test/m/upload", 429, ``, captured()),
		ex("alice", "POST", "https://api.example.test/m/upload", 429, ``, withHeader("retry-after")))
	out := Analyze(xs)
	if len(out) != 6 {
		t.Fatalf("entries=%+v", out)
	}
	if !out[0].Loud || out[0].Template != "/z/export" {
		t.Fatalf("loud first: %+v", out[0])
	}
	// Quiet remainder: template, then method, then verdict.
	want := []string{
		"GET /a/search " + VerdictHeadersObserved,
		"POST /a/search " + VerdictHeadersObserved,
		"POST /m/upload " + Verdict429WithoutRetryAfter,
		"POST /m/upload " + VerdictHeadersObserved,
		"POST /m/upload " + VerdictThrottleObserved,
	}
	for i, w := range want {
		e := out[i+1]
		got := fmt.Sprintf("%s %s %s", e.Method, e.Template, e.Verdict)
		if got != w {
			t.Fatalf("sort[%d]=%s want %s (all %+v)", i+1, got, w, out)
		}
		if e.Loud {
			t.Fatalf("quiet entry marked loud: %+v", e)
		}
	}
}

func TestBadURLsAndSchemesIgnored(t *testing.T) {
	xs := []models.Exchange{
		ex("alice", "POST", "ftp://api.example.test/otp/verify", 200, `{}`, captured()),
		ex("alice", "POST", "://not a url", 200, `{}`, captured()),
		ex("alice", "POST", "", 200, `{}`, captured()),
	}
	xs = append(xs, served(20, "POST", "ftp://api.example.test/export", captured())...)
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("bad scheme/url must be ignored: %+v", out)
	}
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
}

func TestDetailUnknownVerdictAndSubject(t *testing.T) {
	e := Entry{Template: "/search", Method: "GET", Verdict: "future_verdict",
		Identities: []string{"alice"}, Hits: 3, Served: 3, Statuses: []int{200}}
	d := e.Detail()
	if !strings.Contains(d, "GET /search") || !strings.Contains(d, "3 hit(s)") {
		t.Fatalf("detail: %s", d)
	}
	e.Method = ""
	if !strings.HasPrefix(e.Detail(), "/search:") {
		t.Fatalf("detail: %s", e.Detail())
	}
}

func TestInputsNotMutated(t *testing.T) {
	xs := served(20, "POST", "https://api.example.test/otp/verify", captured())
	before := fmt.Sprintf("%+v", xs)
	_ = Analyze(xs)
	if fmt.Sprintf("%+v", xs) != before {
		t.Fatal("input mutated")
	}
}
