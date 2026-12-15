package loginthrottle

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.

func hardeningOnly(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestHardeningIdentityNormalisation(t *testing.T) {
	var exchanges []models.Exchange
	for i := 0; i < 4; i++ {
		exchanges = append(exchanges,
			ex(" alice ", "POST", "https://api.example.test/login", 401),
			ex("alice", "POST", "https://api.example.test/login", 401))
	}
	exchanges = append(exchanges,
		ex("", "POST", "https://api.example.test/login", 200))
	e := hardeningOnly(t, Analyze(exchanges))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
	if !reflect.DeepEqual(e.Failures, map[string]int{"alice": 8}) {
		t.Fatalf("failures = %v, want alice=8 (one identity, not two)", e.Failures)
	}
}

func TestHardeningMethodSanitisation(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST\n# forged", "https://api.example.test/login", 401),
	}))
	if strings.ContainsAny(e.Method, "\n\r#") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("method injection survived: method=%q detail=%q", e.Method, e.Detail())
	}
	// Whitespace/case spellings of one method group together.
	entries := Analyze([]models.Exchange{
		ex("alice", " post ", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test/login", 401),
		ex("alice", "\tPost", "https://api.example.test/login", 401),
	})
	e = hardeningOnly(t, entries)
	if e.Hits != 3 || e.Method != "POST" {
		t.Fatalf("method spellings split grouping: %+v", e)
	}
}

func TestHardeningHostSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test:443/login", 401),
		ex("alice", "POST", "https://api.example.test./login", 401),
	}))
	if e.Hits != 3 || e.Endpoint != "https://api.example.test/login" {
		t.Fatalf("host spellings split grouping: %+v", e)
	}
}

func TestHardeningTemplateFoldsShortIDsAndMatrixParams(t *testing.T) {
	for _, seg := range []string{
		"abc123", "cust_42", "-123", "42.json", "u12345",
		"507f1f77bcf86cd799439011",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/login/"+seg, 401),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Errorf("segment %q leaked verbatim in endpoint %q", seg, e.Endpoint)
		}
	}
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login;jsessionid=zzz999secret", 401),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") ||
		strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("matrix parameter leaked: %q", e.Endpoint)
	}
}

func TestHardeningPathSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/login", 401),
		ex("alice", "POST", "https://api.example.test/API/LOGIN", 401),
		ex("alice", "POST", "https://api.example.test/api/./login", 401),
		ex("alice", "POST", "https://api.example.test/api/x/../login", 401),
		ex("alice", "POST", "https://api.example.test/%61pi/login", 401),
		ex("alice", "POST", "https://api.example.test/api/%6cogin", 401),
	}))
	if e.Hits != 6 {
		t.Fatalf("path spellings split grouping (throttle signal diluted): %+v", e)
	}
}

func TestHardeningLoginPathVariants(t *testing.T) {
	for _, path := range []string{
		"/sign-in", "/log-in", "/logon", "/authenticate",
		"/auth/login", "/users/login", "/account/login",
		"/oauth2/token", "/login.php", "/login.json",
		"/api/v1/auth/sign-in",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test"+path, 401),
		})
		if len(entries) != 1 {
			t.Errorf("path %s: want 1 entry, got %d", path, len(entries))
		}
	}
}

func TestHardeningLockoutPhraseVariants(t *testing.T) {
	for _, body := range []string{
		`{"error":"too-many-attempts"}`,
		`{"error":"rate-limit exceeded"}`,
		`{"error":"account temporarily locked out"}`,
		`{"error":"login throttled"}`,
		`{"error":"slow down"}`,
		`{"error":"try again in 15 minutes"}`,
		`{"error":"maximum login attempts exceeded"}`,
		`{"error":"captcha required"}`,
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", 403, body),
		}))
		if e.Verdict != VerdictThrottleObserved || e.Throttled != 1 {
			t.Errorf("body %s: verdict=%s throttled=%d, want throttle_observed/1",
				body, e.Verdict, e.Throttled)
		}
	}
}

func TestHardeningLockoutPhraseFalsePositives(t *testing.T) {
	// Incidental words in a success/ordinary body are not
	// a throttle: "unlocked" contains "locked".
	for _, body := range []string{
		`{"status":"unlocked","message":"welcome back"}`,
		`{"hint":"your caps lock may be on; too many cooks"}`,
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://api.example.test/login", 200, body),
		}))
		if e.Throttled != 0 || e.Verdict == VerdictThrottleObserved {
			t.Errorf("body %s: throttled=%d verdict=%s, want no throttle",
				body, e.Throttled, e.Verdict)
		}
	}
}

func TestHardeningRetryAfterHeaderCounts(t *testing.T) {
	// Headers are recorded now: a Retry-After response
	// header is a throttle shape even without a 429.
	e := ex("alice", "POST", "https://api.example.test/login", 403)
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "Retry-After", Present: true},
	}
	entry := hardeningOnly(t, Analyze([]models.Exchange{e}))
	if entry.Verdict != VerdictThrottleObserved || entry.Throttled != 1 {
		t.Fatalf("Retry-After ignored: %+v", entry)
	}
}

func TestHardeningFailureStatusShapes(t *testing.T) {
	// 400 with invalid-credentials shape is a failed
	// attempt on many APIs; eight of them with no
	// throttle is the same signal as eight 401s.
	var exchanges []models.Exchange
	for i := 0; i < 8; i++ {
		exchanges = append(exchanges, exBody("alice", "POST",
			"https://api.example.test/login", 400,
			`{"error":"invalid credentials"}`))
	}
	e := hardeningOnly(t, Analyze(exchanges))
	if e.TotalFailures() != 8 || e.Verdict != VerdictNoThrottleObserved {
		t.Fatalf("400 invalid-credentials failures not counted: %+v", e)
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{
		Method: "POST", Endpoint: "https://api.example.test/login",
		Verdict: "bogus_verdict", Hits: 1, Statuses: []int{200},
		Identities: []string{"alice"}, Failures: map[string]int{},
	}
	detail := e.Detail()
	if strings.Contains(detail, "cannot be judged from the recording alone") &&
		strings.Contains(detail, "no failed attempt") {
		t.Fatalf("unknown verdict misreported as inconclusive shape: %q", detail)
	}
}

func TestHardeningValueLeakage(t *testing.T) {
	const secret = "s3cr3t-value-do-not-print"
	e := ex("alice", "POST",
		"https://user:"+secret+"@api.example.test/login/"+secret+"?token="+secret, 401)
	e.RequestBody = `{"password":"` + secret + `"}`
	e.ResponseBody = `{"detail":"` + secret + `"}`
	entry := hardeningOnly(t, Analyze([]models.Exchange{e}))
	if strings.Contains(entry.Endpoint, secret) ||
		strings.Contains(entry.Detail(), secret) {
		t.Fatalf("secret leaked: endpoint=%q detail=%q", entry.Endpoint, entry.Detail())
	}
}

func TestHardeningDeterminismImmutability(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "POST", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test/login", 403),
		exBody("alice", "POST", "https://api.example.test/login", 429, "locked"),
		ex("alice", "GET", "https://api.example.test/signin", 200),
	}
	before := make([]models.Exchange, len(input))
	copy(before, input)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(input, before) {
		t.Fatalf("input mutated: %+v", input)
	}
	// Returned slices/maps must not alias internal state:
	// mutating one result must not change the next.
	if len(first) > 0 {
		first[0].Identities = append(first[0].Identities, "mallory")
		first[0].Failures["mallory"] = 99
		second := Analyze(input)
		for _, e := range second {
			for _, id := range e.Identities {
				if id == "mallory" {
					t.Fatalf("returned slice aliases internal state: %+v", e)
				}
			}
			if e.Failures["mallory"] != 0 {
				t.Fatalf("returned map aliases internal state: %+v", e)
			}
		}
	}
}

func TestHardeningCrossHostSeparation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://a.example.test/login", 401),
		ex("alice", "POST", "https://b.example.test/login", 401),
		ex("alice", "POST", "http://a.example.test/login", 401),
	})
	if len(entries) != 3 {
		t.Fatalf("cross-host/scheme merged: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || e.TotalFailures() != 1 {
			t.Fatalf("entry = %+v", e)
		}
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	// 429 always throttles; 428/430 do not. 401/403 fail;
	// 400/404/500 without credential shape do not.
	for status, wantThrottled := range map[int]int{429: 1, 428: 0, 430: 0} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/login", status),
		}))
		if e.Throttled != wantThrottled {
			t.Errorf("status %d throttled=%d, want %d", status, e.Throttled, wantThrottled)
		}
	}
	for _, status := range []int{400, 404, 500, 302, 200} {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/login", status),
		}))
		if e.TotalFailures() != 0 {
			t.Errorf("status %d counted as failure: %+v", status, e)
		}
	}
}
