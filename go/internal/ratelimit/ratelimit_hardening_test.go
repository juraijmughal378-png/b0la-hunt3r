package ratelimit

// Hardening tests (2026-12-15). Three tests encode the
// documented contract and currently FAIL against real
// bugs, reported to the parent, not fixed here:
//
//   - TestHardeningSensitiveSegmentSecretNotPrinted:
//     templateOf lowercases a segment carrying a
//     sensitive token verbatim instead of folding it,
//     so /reset/reset-<secret> prints the secret in
//     Template and Detail, against the value-free /
//     token-folding contract.
//   - TestHardeningEncodedSpellingGroupsWithPlain:
//     /otp/verify and /%6ftp/verify are the same
//     endpoint (encoded spelling is documented as
//     matching) but template differently, splitting
//     the per-identity count 10+10 so no loud verdict.
//   - TestHardeningCoexistingEntriesIndependent:
//     verdicts coexisting on one endpoint share the
//     Identities/Statuses backing slices; mutating
//     one entry corrupts its siblings.
//
// Observations deliberately NOT encoded as failures
// (documented or ambiguous semantics): a body phrase
// on a 200 response ("too many results") counts as
// throttle evidence and suppresses the loud verdict —
// the package doc says any response body; twenty
// served hits under the empty identity label count as
// one identity; identity labels are case-sensitive
// ("alice" 10 + "Alice" 10 does not flag); a
// non-sensitive path segment keeps its case, so
// /Users/otp/verify and /users/otp/verify group
// separately; a header named exactly "ratelimit-"
// matches the RateLimit-* prefix rule.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// --- concurrency: Analyze is pure; concurrent calls on
// the same input must be race-free and identical. ---

func TestHardeningConcurrentAnalyze(t *testing.T) {
	xs := served(25, "POST", "https://api.example.test/otp/verify", captured())
	xs = append(xs, ex("bob", "POST", "https://api.example.test/otp/verify",
		429, ``, withHeader("retry-after")))
	xs = append(xs, served(20, "GET", "https://api.example.test/search", nil)...)
	baseline := Analyze(xs)
	if len(baseline) == 0 {
		t.Fatal("baseline must produce entries")
	}
	const workers, rounds = 32, 50
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				if got := Analyze(xs); !reflect.DeepEqual(got, baseline) {
					errs <- fmt.Sprintf("concurrent result differs: %+v vs %+v", got, baseline)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

func TestHardeningConcurrentDistinctInputs(t *testing.T) {
	inputs := [][]models.Exchange{
		served(20, "POST", "https://api.example.test/otp/verify", captured()),
		served(20, "GET", "https://api.example.test/export", nil),
		{ex("alice", "POST", "https://api.example.test/sms/send", 429, ``, captured())},
		served(25, "POST", "https://api.example.test/login/token", captured()),
	}
	baselines := make([][]Entry, len(inputs))
	for i, in := range inputs {
		baselines[i] = Analyze(in)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for w := 0; w < 64; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			idx := w % len(inputs)
			for i := 0; i < 25; i++ {
				if got := Analyze(inputs[idx]); !reflect.DeepEqual(got, baselines[idx]) {
					errs <- fmt.Sprintf("input %d result differs", idx)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

// --- determinism / immutability ---

func TestHardeningDeterministicAcrossOrder(t *testing.T) {
	xs := []models.Exchange{}
	xs = append(xs, served(20, "POST", "https://api.example.test/otp/verify", captured())...)
	xs = append(xs, ex("bob", "GET", "https://api.example.test/search", 200, `{}`, withHeader("ratelimit-limit")))
	xs = append(xs, ex("carol", "POST", "https://api.example.test/sms/send", 429, ``, captured()))
	xs = append(xs, ex("alice", "POST", "https://api.example.test/sms/send", 429, ``, withHeader("retry-after")))
	xs = append(xs, served(20, "GET", "https://api.example.test/export", nil)...)
	baseline := Analyze(xs)
	for i := 0; i < 100; i++ {
		if got := Analyze(xs); !reflect.DeepEqual(got, baseline) {
			t.Fatalf("run %d differs", i)
		}
	}
	reversed := make([]models.Exchange, len(xs))
	for i, e := range xs {
		reversed[len(xs)-1-i] = e
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, baseline)
	}
	// Rotation too.
	rot := append(append([]models.Exchange{}, xs[7:]...), xs[:7]...)
	if got := Analyze(rot); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("rotated input differs")
	}
}

func TestHardeningInputDeepNotMutated(t *testing.T) {
	xs := served(20, "POST", "https://api.example.test/otp/verify", withHeader("retry-after"))
	xs[0].RequestBody = `{"otp":"123456"}`
	snapshot := make([]models.Exchange, len(xs))
	for i, e := range xs {
		snapshot[i] = e
		snapshot[i].ResponseHeaders = append([]models.HeaderRecord{}, e.ResponseHeaders...)
	}
	_ = Analyze(xs)
	if !reflect.DeepEqual(xs, snapshot) {
		t.Fatal("input exchanges or headers mutated")
	}
}

// --- per-identity threshold edges ---

func TestHardeningPerIdentityExactEdges(t *testing.T) {
	url := "https://api.example.test/otp/verify"
	// 19 alice + 19 bob: nobody at threshold.
	xs := served(19, "POST", url, captured())
	for i := 0; i < 19; i++ {
		xs = append(xs, ex("bob", "POST", url, 200, `{}`, captured()))
	}
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("19+19 must not flag: %+v", out)
	}
	// One more alice: loud, group counts include bob.
	xs = append(xs, ex("alice", "POST", url, 200, `{}`, captured()))
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("20 alice + 19 bob must flag loud: %+v", out)
	}
	if out[0].Hits != 39 || out[0].Served != 39 ||
		strings.Join(out[0].Identities, ",") != "alice,bob" {
		t.Fatalf("group counts: %+v", out[0])
	}
	// Throttle evidence from ANOTHER identity still
	// suppresses: evidence is per endpoint group.
	xs = append(xs, ex("bob", "POST", url, 429, ``, withHeader("retry-after")))
	seen := verdicts(Analyze(xs))
	if _, ok := seen[VerdictNoEvidenceManyHits]; ok {
		t.Fatalf("bob's guided 429 must suppress alice's loud: %+v", seen)
	}
	if _, ok := seen[VerdictThrottleObserved]; !ok {
		t.Fatalf("want throttle observed: %+v", seen)
	}
}

// --- status boundaries ---

func TestHardeningStatusBoundaries(t *testing.T) {
	url := "https://api.example.test/search"
	// 200 and 299 serve; 199 and 300 do not.
	xs := []models.Exchange{}
	for i := 0; i < 10; i++ {
		xs = append(xs, ex("alice", "GET", url, 200, `{}`, captured()))
		xs = append(xs, ex("alice", "GET", url, 299, `{}`, captured()))
		xs = append(xs, ex("alice", "GET", url, 199, `{}`, captured()))
		xs = append(xs, ex("alice", "GET", url, 300, `{}`, captured()))
	}
	out := Analyze(xs)
	if len(out) != 1 || out[0].Served != 20 || out[0].Hits != 40 {
		t.Fatalf("2xx boundaries: %+v", out)
	}
	if got := joinStatuses(out[0].Statuses); got != "199,200,299,300" {
		t.Fatalf("statuses %s", got)
	}
	// Status 0 (no response recorded) is a hit, never
	// served, never throttled.
	xs = served(19, "GET", url, captured())
	xs = append(xs, ex("alice", "GET", url, 0, ``, captured()))
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("status 0 must not pad served: %+v", out)
	}
	// 428/430 are not throttling.
	for _, status := range []int{428, 430} {
		out := Analyze([]models.Exchange{
			ex("alice", "GET", url, status, ``, captured())})
		if len(out) != 0 {
			t.Fatalf("status %d must not count as 429: %+v", status, out)
		}
	}
}

// --- 429 classification matrix ---

func TestHardening429ClassificationMatrix(t *testing.T) {
	url := "https://api.example.test/sms/send"
	// Body guidance with headers never captured: guided.
	out := Analyze([]models.Exchange{
		ex("alice", "POST", url, 429, `{"error":"rate limit"}`, nil)})
	if len(out) != 1 || out[0].Verdict != VerdictThrottleObserved {
		t.Fatalf("body-guided bare 429: %+v", out)
	}
	// Unguided + bare coexist: both verdicts.
	out = Analyze([]models.Exchange{
		ex("alice", "POST", url, 429, ``, captured()),
		ex("alice", "POST", url, 429, ``, nil),
	})
	seen := verdicts(out)
	if len(out) != 2 {
		t.Fatalf("unguided+bare entries: %+v", out)
	}
	if _, ok := seen[Verdict429WithoutRetryAfter]; !ok {
		t.Fatalf("missing unguided verdict: %+v", seen)
	}
	if _, ok := seen[VerdictThrottleObserved]; !ok {
		t.Fatalf("missing bare throttle verdict: %+v", seen)
	}
	if e := seen[VerdictThrottleObserved]; e.Throttled != 2 || e.Hits != 2 {
		t.Fatalf("group counts on coexisting verdict: %+v", e)
	}
	// Retry-After Present=false on a captured 429 is
	// still unguided.
	headers := []models.HeaderRecord{
		{Name: "content-type", Present: true},
		{Name: "retry-after", Present: false},
	}
	out = Analyze([]models.Exchange{ex("alice", "POST", url, 429, ``, headers)})
	if len(out) != 1 || out[0].Verdict != Verdict429WithoutRetryAfter {
		t.Fatalf("absent retry-after must be unguided: %+v", out)
	}
	// Header evidence on a 500 still counts as posture
	// evidence and suppresses loud (documented: header
	// present on some response).
	xs := append(served(20, "POST", url, captured()),
		ex("alice", "POST", url, 500, ``, withHeader("x-ratelimit-limit")))
	seen = verdicts(Analyze(xs))
	if _, ok := seen[VerdictNoEvidenceManyHits]; ok {
		t.Fatalf("header on 500 must suppress loud: %+v", seen)
	}
	if _, ok := seen[VerdictHeadersObserved]; !ok {
		t.Fatalf("want headers observed: %+v", seen)
	}
}

// --- body phrase edges ---

func TestHardeningBodyPhraseEdges(t *testing.T) {
	url := "https://api.example.test/invite"
	// Unicode-uppercase phrase still matches.
	xs := append(served(20, "POST", url, captured()),
		ex("alice", "POST", url, 403, `TOO MANY REQUESTS`, captured()))
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("uppercase phrase must suppress: %+v", out)
	}
	// Near misses are not evidence.
	for _, body := range []string{
		`too-many requests`, `ratelimit exceeded`,
		`rate_limit exceeded`, `too  many`, `many requests`,
	} {
		xs = append(served(20, "POST", url, captured()),
			ex("alice", "POST", url, 403, body, captured()))
		out := Analyze(xs)
		if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
			t.Fatalf("near-miss body %q must not suppress: %+v", body, out)
		}
	}
}

// --- sensitive / excluded token edges ---

func TestHardeningTokenEdges(t *testing.T) {
	sensitive := []string{
		"/verifyOTP", "/OTP2Verify", "/v2/search",
		"/api/token2/refresh-token", // refresh+token
		"/%6cogin-history/search",   // encoded login-history: excluded, see below
	}
	for _, path := range sensitive[:4] {
		out := Analyze(served(20, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
			t.Fatalf("path %s must be sensitive: %+v", path, out)
		}
	}
	// Percent-encoded login token is still excluded.
	for _, path := range []string{
		"/%6cogin/token", "/login%2Dhistory/search",
		"/auth/%73ignin/otp",
	} {
		out := Analyze(served(25, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 0 {
			t.Fatalf("encoded login path %s must be excluded: %+v", path, out)
		}
	}
	// Double-encoded login decodes once to %6cogin,
	// which is not the login token: the token endpoint
	// inventories. (One decoding pass, stated.)
	out := Analyze(served(20, "POST",
		"https://api.example.test/%256cogin/token", captured()))
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("double-encoded login must not exclude: %+v", out)
	}
	// Digit-glued tokens do not match.
	for _, path := range []string{"/2otp", "/otp2fa", "/search2"} {
		out := Analyze(served(25, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 0 {
			t.Fatalf("path %s must not be sensitive: %+v", path, out)
		}
	}
}

// --- URL shape edges ---

func TestHardeningURLShapes(t *testing.T) {
	// Uppercase scheme, scheme-relative, and bare
	// relative paths all inventory.
	for _, raw := range []string{
		"HTTPS://api.example.test/otp/verify",
		"//api.example.test/otp/verify",
		"otp/verify",
		"/otp/verify",
	} {
		out := Analyze(served(20, "POST", raw, captured()))
		if len(out) != 1 || out[0].Template != "/otp/verify" {
			t.Fatalf("url %q: %+v", raw, out)
		}
	}
	// Non-http schemes and opaque forms are ignored.
	for _, raw := range []string{
		"ws://api.example.test/otp/verify",
		"javascript:otp/verify",
		"https:otp/verify",
		"data:text/plain,otp",
	} {
		out := Analyze(served(25, "POST", raw, captured()))
		if len(out) != 0 {
			t.Fatalf("url %q must be ignored: %+v", raw, out)
		}
	}
	// Userinfo, query and fragment never reach the
	// template or Detail.
	secret := "SECRET-VALUE-987"
	out := Analyze(served(20, "POST",
		"https://alice:"+secret+"@api.example.test/otp/verify?next="+secret+"#"+secret,
		captured()))
	if len(out) != 1 {
		t.Fatalf("entries: %+v", out)
	}
	if strings.Contains(out[0].Template, secret) ||
		strings.Contains(out[0].Detail(), secret) ||
		strings.Contains(out[0].Template, "alice") {
		t.Fatalf("url secret leaked: %+v / %s", out[0], out[0].Detail())
	}
}

// --- template folding edges ---

func TestHardeningTemplateFolding(t *testing.T) {
	// Uppercase UUID and ObjectId fold to {id}.
	out := Analyze(served(20, "GET",
		"https://api.example.test/download/AAAAAAAA-1111-2222-3333-444444444444", captured()))
	if len(out) != 1 || out[0].Template != "/download/{id}" {
		t.Fatalf("uppercase uuid: %+v", out)
	}
	out = Analyze(served(20, "GET",
		"https://api.example.test/download/0123456789ABCDEF01234567", captured()))
	if len(out) != 1 || out[0].Template != "/download/{id}" {
		t.Fatalf("uppercase objectid: %+v", out)
	}
	// Token-shaped segment in a non-sensitive position
	// folds to {redacted}, never verbatim.
	secret := "abcdef1234567890abcdef1234567890"
	out = Analyze(served(20, "GET",
		"https://api.example.test/files/"+secret+"/download", captured()))
	if len(out) != 1 {
		t.Fatalf("entries: %+v", out)
	}
	if strings.Contains(out[0].Template, secret) ||
		strings.Contains(out[0].Detail(), secret) {
		t.Fatalf("token segment leaked: %+v", out[0])
	}
	// Method whitespace/case groups together; empty
	// method is its own group.
	xs := append(served(10, " post ", "https://api.example.test/search", captured()),
		served(10, "POST", "https://api.example.test/search", captured())...)
	out = Analyze(xs)
	if len(out) != 1 || out[0].Method != "POST" || out[0].Hits != 20 {
		t.Fatalf("method normalisation grouping: %+v", out)
	}
	xs = append(served(10, "", "https://api.example.test/search", captured()),
		served(10, "GET", "https://api.example.test/search", captured())...)
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("empty method must not merge with GET: %+v", out)
	}
}

// --- identities / statuses aggregation ---

func TestHardeningIdentitiesStatusesSortedDedup(t *testing.T) {
	url := "https://api.example.test/search"
	xs := []models.Exchange{
		ex("carol", "GET", url, 500, ``, withHeader("ratelimit-limit")),
		ex("alice", "GET", url, 200, `{}`, captured()),
		ex("bob", "GET", url, 200, `{}`, captured()),
		ex("alice", "GET", url, 404, ``, captured()),
		ex("bob", "GET", url, 500, ``, captured()),
	}
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictHeadersObserved {
		t.Fatalf("entries: %+v", out)
	}
	if strings.Join(out[0].Identities, ",") != "alice,bob,carol" {
		t.Fatalf("identities: %v", out[0].Identities)
	}
	if got := joinStatuses(out[0].Statuses); got != "200,404,500" {
		t.Fatalf("statuses %s", got)
	}
	if out[0].Hits != 5 || out[0].Served != 2 || out[0].Throttled != 0 {
		t.Fatalf("counts: %+v", out[0])
	}
}

// --- scale sanity ---

func TestHardeningLargeInputCountsExact(t *testing.T) {
	xs := make([]models.Exchange, 0, 50000)
	for i := 0; i < 50000; i++ {
		status := 200
		if i%1000 == 999 {
			status = 429
		}
		xs = append(xs, ex("alice", "POST",
			fmt.Sprintf("https://api.example.test/otp/verify/%d", i),
			status, `{"ok":true}`, captured()))
	}
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != Verdict429WithoutRetryAfter {
		t.Fatalf("entries: %+v", out)
	}
	if out[0].Hits != 50000 || out[0].Served != 49950 || out[0].Throttled != 50 {
		t.Fatalf("counts: %+v", out[0])
	}
	if out[0].Template != "/otp/verify/{id}" {
		t.Fatalf("template: %s", out[0].Template)
	}
}

// --- BUG: sensitive segment carrying a secret prints
// verbatim (see file header). ---

func TestHardeningSensitiveSegmentSecretNotPrinted(t *testing.T) {
	secret := "abcdef1234567890abcdef12345678"
	for _, path := range []string{
		"/reset/reset-" + secret,
		"/download/token-" + secret,
		"/otp/verify-" + secret,
	} {
		out := Analyze(served(20, "POST", "https://api.example.test"+path, captured()))
		if len(out) != 1 {
			t.Fatalf("path %s entries: %+v", path, out)
		}
		if strings.Contains(out[0].Template, secret) {
			t.Fatalf("secret printed in template for %s: %s", path, out[0].Template)
		}
		if strings.Contains(out[0].Detail(), secret) {
			t.Fatalf("secret printed in detail for %s: %s", path, out[0].Detail())
		}
	}
}

// --- BUG: encoded spelling groups separately (see
// file header). ---

func TestHardeningEncodedSpellingGroupsWithPlain(t *testing.T) {
	xs := append(served(10, "POST", "https://api.example.test/otp/verify", captured()),
		served(10, "POST", "https://api.example.test/%6ftp/verify", captured())...)
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits ||
		out[0].Hits != 20 || out[0].Template != "/otp/verify" {
		t.Fatalf("encoded+plain spellings must group as one endpoint: %+v", out)
	}
}

// --- BUG: coexisting entries share slices (see file
// header). ---

func TestHardeningCoexistingEntriesIndependent(t *testing.T) {
	url := "https://api.example.test/sms/send"
	out := Analyze([]models.Exchange{
		ex("alice", "POST", url, 429, ``, captured()),
		ex("alice", "POST", url, 429, ``, withHeader("retry-after")),
	})
	if len(out) < 2 {
		t.Fatalf("need coexisting entries: %+v", out)
	}
	out[0].Identities[0] = "MUTATED"
	out[0].Statuses[0] = 999
	for _, e := range out[1:] {
		if e.Identities[0] == "MUTATED" || e.Statuses[0] == 999 {
			t.Fatalf("mutating one entry corrupted sibling: %+v", e)
		}
	}
}
