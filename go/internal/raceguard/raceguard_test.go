package raceguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, reqBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: reqBody}
}

// captured builds a captured-header record set with the
// named headers present. An empty call is still
// captured (non-nil), which is the whole point: nil
// means not captured, empty means captured-and-absent.
func captured(names ...string) []models.HeaderRecord {
	out := []models.HeaderRecord{}
	for _, n := range names {
		out = append(out, models.HeaderRecord{Name: n, Present: true})
	}
	return out
}

func exH(identity, method, url string, status int, reqBody string, headers []models.HeaderRecord) models.Exchange {
	e := ex(identity, method, url, status, reqBody)
	e.RequestHeaders = headers
	return e
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func find(t *testing.T, entries []Entry, verdict string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Verdict == verdict {
			return e
		}
	}
	t.Fatalf("no %s in %+v", verdict, entries)
	return Entry{}
}

func TestDuplicateSuccess(t *testing.T) {
	body := `{"code":"SECRET-COUPON-VALUE"}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/coupon/redeem", 200, body),
		ex("alice", "POST", "https://api.example.test/v1/coupon/redeem", 200, body),
		ex("alice", "POST", "https://api.example.test/v1/coupon/redeem", 201, body),
	})
	// Headers were not captured, so the guard verdict is
	// unjudgeable; the duplicate stands alone, loud, and
	// suppresses the quiet surface entry.
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictDuplicateSuccess || !e.Loud {
		t.Fatalf("verdict/loud wrong: %+v", e)
	}
	if e.Hits != 3 || e.Successes != 3 || e.MaxDuplicates != 3 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if e.Template != "/v1/coupon/redeem" || e.Method != "POST" {
		t.Fatalf("template/method wrong: %+v", e)
	}
	if e.HeadersCaptured {
		t.Fatalf("headers were nil, must not claim captured: %+v", e)
	}
	if !reflect.DeepEqual(e.Statuses, []int{200, 201}) {
		t.Fatalf("statuses wrong: %+v", e)
	}
	if strings.Contains(e.Detail(), "SECRET-COUPON-VALUE") ||
		strings.Contains(e.Template, "SECRET") {
		t.Fatalf("body leaked: %s / %s", e.Detail(), e.Template)
	}
	if !strings.Contains(e.Detail(), "3 times") {
		t.Fatalf("detail should carry the duplicate count: %s", e.Detail())
	}
}

func TestDuplicateBoundaryOnceIsNotDuplicate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/redeem", 200, `{"code":"x"}`),
	})
	seen := verdicts(entries)
	if seen[VerdictDuplicateSuccess] {
		t.Fatalf("one success is not a duplicate: %+v", entries)
	}
	if !seen[VerdictUnguardedSurface] || len(entries) != 1 {
		t.Fatalf("want quiet surface only: %+v", entries)
	}
	if entries[0].MaxDuplicates != 1 {
		t.Fatalf("largest identical-body success count should be 1: %+v", entries[0])
	}
}

func TestDifferentBodyOrIdentityIsNotDuplicate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/transfer", 200, `{"amount":10}`),
		ex("alice", "POST", "https://api.example.test/v1/transfer", 200, `{"amount":20}`),
		ex("bob", "POST", "https://api.example.test/v1/transfer", 200, `{"amount":10}`),
	})
	if verdicts(entries)[VerdictDuplicateSuccess] {
		t.Fatalf("different body / different identity must not duplicate: %+v", entries)
	}
	e := find(t, entries, VerdictUnguardedSurface)
	if e.Hits != 3 || e.Successes != 3 || e.MaxDuplicates != 1 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities wrong: %+v", e)
	}
}

func TestDuplicateNeedsSameMethodAndTemplate(t *testing.T) {
	// Same body, same identity, but POST vs PUT and a
	// different endpoint: no pair shares method+template.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/redeem", 200, `{"code":"x"}`),
		ex("alice", "PUT", "https://api.example.test/v1/redeem", 200, `{"code":"x"}`),
		ex("alice", "POST", "https://api.example.test/v1/claim", 200, `{"code":"x"}`),
	})
	if verdicts(entries)[VerdictDuplicateSuccess] {
		t.Fatalf("method/template must match for a duplicate: %+v", entries)
	}
	if len(entries) != 3 {
		t.Fatalf("want three quiet surface entries: %+v", entries)
	}
}

func TestDuplicateAcrossFoldedIDs(t *testing.T) {
	// Two object IDs of one endpoint fold to one
	// template, so the identical body counts twice.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/redeem/111", 200, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/redeem/222", 200, `{}`),
	})
	e := find(t, entries, VerdictDuplicateSuccess)
	if e.Template != "/v1/redeem/{id}" || e.MaxDuplicates != 2 {
		t.Fatalf("folded duplicate wrong: %+v", e)
	}
}

func TestDuplicateEmptyBody(t *testing.T) {
	// A bodyless one-time operation served twice is the
	// same telltale; the empty body hashes like any other.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/vote/42", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/vote/42", 200, ""),
	})
	if !verdicts(entries)[VerdictDuplicateSuccess] {
		t.Fatalf("empty-body duplicate must flag: %+v", entries)
	}
}

func TestRefusedTwinIsNotDuplicateSuccess(t *testing.T) {
	// One success, one refusal of the identical body:
	// the guard held the second time. No duplicate, and
	// the refusal is counted, not hidden.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/redeem", 200, `{"code":"x"}`),
		ex("alice", "POST", "https://api.example.test/v1/redeem", 409, `{"code":"x"}`),
	})
	if verdicts(entries)[VerdictDuplicateSuccess] {
		t.Fatalf("a refused twin is not a duplicate success: %+v", entries)
	}
	e := find(t, entries, VerdictUnguardedSurface)
	if e.Hits != 2 || e.Successes != 1 || e.MaxDuplicates != 1 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if !reflect.DeepEqual(e.Statuses, []int{200, 409}) {
		t.Fatalf("statuses wrong: %+v", e)
	}
}

func TestMaxDuplicatesIsLargestGroup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/claim", 200, `{"a":1}`),
		ex("alice", "POST", "https://api.example.test/v1/claim", 200, `{"a":1}`),
		ex("alice", "POST", "https://api.example.test/v1/claim", 200, `{"a":1}`),
		ex("bob", "POST", "https://api.example.test/v1/claim", 200, `{"b":2}`),
		ex("bob", "POST", "https://api.example.test/v1/claim", 200, `{"b":2}`),
		ex("alice", "POST", "https://api.example.test/v1/claim", 200, `{"c":3}`),
	})
	e := find(t, entries, VerdictDuplicateSuccess)
	if e.MaxDuplicates != 3 || e.Successes != 6 || e.Hits != 6 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities wrong: %+v", e)
	}
}

func TestNoIdempotencyGuard(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/wallet/withdraw", 200,
			`{"amount":50}`, captured("content-type", "authorization")),
	})
	if len(entries) != 1 {
		t.Fatalf("loud verdict must suppress quiet surface: %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictNoIdempotencyGuard || !e.Loud {
		t.Fatalf("verdict/loud wrong: %+v", e)
	}
	if !e.HeadersCaptured || e.Successes != 1 {
		t.Fatalf("captured/successes wrong: %+v", e)
	}
	if !strings.Contains(e.Detail(), "no idempotency-key") {
		t.Fatalf("detail should name the missing guard: %s", e.Detail())
	}
}

func TestHeadersNotCapturedIsUnjudgeable(t *testing.T) {
	// Nil RequestHeaders: the guard may exist unseen.
	// Quiet surface only, never the loud guard verdict.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/wallet/withdraw", 200, `{"amount":50}`),
	})
	seen := verdicts(entries)
	if seen[VerdictNoIdempotencyGuard] {
		t.Fatalf("nil headers must never read as absent: %+v", entries)
	}
	e := find(t, entries, VerdictUnguardedSurface)
	if e.Loud || e.HeadersCaptured {
		t.Fatalf("quiet entry wrong: %+v", e)
	}
	if !strings.Contains(e.Detail(), "headers captured: false") {
		t.Fatalf("detail should state capture state: %s", e.Detail())
	}
}

func TestCapturedEmptyHeadersStillJudgeable(t *testing.T) {
	// Captured-but-empty (non-nil, zero records) is
	// judgeable: no guard header was sent.
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/checkout", 200, `{}`, captured()),
	})
	if !verdicts(entries)[VerdictNoIdempotencyGuard] {
		t.Fatalf("captured-empty must judge: %+v", entries)
	}
}

func TestEachGuardHeaderSuppresses(t *testing.T) {
	for _, name := range []string{
		"idempotency-key", "Idempotency-Key",
		"x-idempotency-key", "X-IDEMPOTENCY-KEY",
		"if-match", "If-Match",
		"if-unmodified-since", "If-Unmodified-Since",
	} {
		entries := Analyze([]models.Exchange{
			exH("alice", "POST", "https://api.example.test/v1/payment", 200,
				`{"amount":1}`, captured(name)),
		})
		if verdicts(entries)[VerdictNoIdempotencyGuard] {
			t.Fatalf("guard header %q must suppress: %+v", name, entries)
		}
		e := find(t, entries, VerdictUnguardedSurface)
		if !e.HeadersCaptured {
			t.Fatalf("headers were captured for %q: %+v", name, e)
		}
	}
}

func TestGuardHeaderNotPresentDoesNotSuppress(t *testing.T) {
	// A record with Present=false is not a sent header.
	headers := []models.HeaderRecord{
		{Name: "idempotency-key", Present: false},
		{Name: "content-type", Present: true},
	}
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/payment", 200, `{}`, headers),
	})
	if !verdicts(entries)[VerdictNoIdempotencyGuard] {
		t.Fatalf("Present=false must not count as a guard: %+v", entries)
	}
}

func TestGuardOnAnyServedHitSuppresses(t *testing.T) {
	// One served hit carried a key, another captured
	// served hit did not: per spec the verdict needs no
	// guard on ANY served hit, so it stays quiet.
	// Bodies differ so no duplicate verdict interferes.
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/transfer", 200,
			`{"amount":1}`, captured("idempotency-key")),
		exH("alice", "POST", "https://api.example.test/v1/transfer", 200,
			`{"amount":2}`, captured("content-type")),
	})
	if verdicts(entries)[VerdictNoIdempotencyGuard] {
		t.Fatalf("guard on any served hit suppresses: %+v", entries)
	}
	find(t, entries, VerdictUnguardedSurface)
}

func TestGuardOnlyOnRefusedHitDoesNotSuppress(t *testing.T) {
	// The guard verdict judges served hits: a key on a
	// refused request says nothing about the honoured one.
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/transfer", 409,
			`{"amount":1}`, captured("idempotency-key")),
		exH("alice", "POST", "https://api.example.test/v1/transfer", 200,
			`{"amount":2}`, captured("content-type")),
	})
	e := find(t, entries, VerdictNoIdempotencyGuard)
	if e.Hits != 2 || e.Successes != 1 {
		t.Fatalf("counts wrong: %+v", e)
	}
}

func TestCapturedOnlyOnRefusedHitIsUnjudgeable(t *testing.T) {
	// Served hit headers nil, refused hit captured:
	// the served request's guard state is unknown.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/transfer", 200, `{"amount":1}`),
		exH("alice", "POST", "https://api.example.test/v1/transfer", 409,
			`{"amount":2}`, captured("content-type")),
	})
	if verdicts(entries)[VerdictNoIdempotencyGuard] {
		t.Fatalf("served headers not captured: unjudgeable: %+v", entries)
	}
	e := find(t, entries, VerdictUnguardedSurface)
	// HeadersCaptured describes the group: one hit did
	// carry captured headers.
	if !e.HeadersCaptured {
		t.Fatalf("group headers-captured wrong: %+v", e)
	}
}

func TestBothLoudVerdictsNoQuiet(t *testing.T) {
	body := `{"code":"x"}`
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/redeem", 200, body, captured("content-type")),
		exH("alice", "POST", "https://api.example.test/v1/redeem", 200, body, captured("content-type")),
	})
	seen := verdicts(entries)
	if !seen[VerdictDuplicateSuccess] || !seen[VerdictNoIdempotencyGuard] {
		t.Fatalf("both loud verdicts expected: %+v", entries)
	}
	if seen[VerdictUnguardedSurface] || len(entries) != 2 {
		t.Fatalf("quiet surface must be suppressed by loud: %+v", entries)
	}
	// Same template+method: verdict name breaks the tie.
	if entries[0].Verdict != VerdictDuplicateSuccess ||
		entries[1].Verdict != VerdictNoIdempotencyGuard {
		t.Fatalf("tiebreak order wrong: %+v", entries)
	}
	for _, e := range entries {
		if !e.Loud || e.Hits != 2 || e.Successes != 2 || e.MaxDuplicates != 2 {
			t.Fatalf("entry wrong: %+v", e)
		}
	}
}

func TestRefusedOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/coupon/redeem", 409, `{"code":"x"}`),
		ex("bob", "POST", "https://api.example.test/v1/coupon/redeem", 429, `{"code":"y"}`),
		ex("alice", "POST", "https://api.example.test/v1/coupon/redeem", 400, `{"code":"x"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictRefusedOnly || e.Loud {
		t.Fatalf("verdict/loud wrong: %+v", e)
	}
	if e.Hits != 3 || e.Successes != 0 || e.MaxDuplicates != 0 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if !reflect.DeepEqual(e.Statuses, []int{400, 409, 429}) {
		t.Fatalf("statuses wrong: %+v", e)
	}
	if !strings.Contains(e.Detail(), "only refused") {
		t.Fatalf("detail wrong: %s", e.Detail())
	}
}

func TestRefusedOnlyNeedsEveryHitRefused(t *testing.T) {
	// 5xx and 3xx are not refusals: a group mixing them
	// with 4xx, or holding only them, says nothing
	// about a guard and emits nothing.
	for _, statuses := range [][]int{{500}, {302}, {409, 500}, {429, 301}, {0}, {600}} {
		var exchanges []models.Exchange
		for _, s := range statuses {
			exchanges = append(exchanges,
				ex("alice", "POST", "https://api.example.test/v1/redeem", s, `{}`))
		}
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("statuses %v must emit nothing: %+v", statuses, entries)
		}
	}
}

func TestSuccessStatusBoundaries(t *testing.T) {
	// 200 and 299 are served; 199 and 300 are not.
	for _, tc := range []struct {
		status int
		served bool
	}{{199, false}, {200, true}, {204, true}, {299, true}, {300, false}} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/v1/claim", tc.status, `{}`),
		})
		served := verdicts(entries)[VerdictUnguardedSurface]
		if served != tc.served {
			t.Fatalf("status %d served=%v want %v: %+v", tc.status, served, tc.served, entries)
		}
	}
}

func TestReadOnlyMethodsIgnored(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "OPTIONS", "TRACE", ""} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.example.test/v1/balance", 200, `{}`),
			ex("alice", method, "https://api.example.test/v1/balance", 200, `{}`),
		})
		if len(entries) != 0 {
			t.Fatalf("method %q must be ignored: %+v", method, entries)
		}
	}
}

func TestAllMutatingMethodsCount(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.example.test/v1/reserve/7", 200, `{}`),
		})
		e := find(t, entries, VerdictUnguardedSurface)
		if e.Method != method {
			t.Fatalf("method wrong: %+v", e)
		}
	}
}

func TestMethodCaseNormalisedAndGrouped(t *testing.T) {
	body := `{"code":"x"}`
	entries := Analyze([]models.Exchange{
		ex("alice", "post", "https://api.example.test/v1/redeem", 200, body),
		ex("alice", "Post", "https://api.example.test/v1/redeem", 200, body),
	})
	e := find(t, entries, VerdictDuplicateSuccess)
	if e.Method != "POST" || e.Hits != 2 {
		t.Fatalf("method grouping wrong: %+v", e)
	}
}

func TestNonRaceEndpointsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Ordinary mutation, repeated identically.
		ex("alice", "POST", "https://api.example.test/v1/profile", 200, `{"name":"a"}`),
		ex("alice", "POST", "https://api.example.test/v1/profile", 200, `{"name":"a"}`),
		// Substring lookalikes never match.
		ex("alice", "POST", "https://api.example.test/v1/likely", 200, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/redeemed", 200, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/balances", 200, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/creditcard", 200, `{}`),
		ex("alice", "POST", "https://api.example.test/v1/unlimited", 200, `{}`),
		// "like" is deliberately excluded as too noisy.
		ex("alice", "POST", "https://api.example.test/v1/posts/9/like", 200, `{}`),
		// A race word in the query string is not a path segment.
		ex("alice", "POST", "https://api.example.test/v1/profile?action=redeem", 200, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("non-race endpoints must be ignored: %+v", entries)
	}
}

func TestRaceTokenForms(t *testing.T) {
	for _, path := range []string{
		"/v1/redeem",                    // exact segment
		"/v1/coupon-redeem",             // hyphen token
		"/v1/wallet_transfer",           // underscore token
		"/v1/REDEEM",                    // case-insensitive
		"/v1/gift-card/apply",           // joined tokens
		"/v1/gift_card/apply",           // joined, underscore
		"/v1/giftCard/apply",            // camelCase lowers to giftcard
		"/v1/topup",                     // exact compound
		"/v1/top-up",                    // joined tokens
		"/v1/top_up",                    // joined, underscore
		"/v1/topUp",                     // camelCase lowers to topup
		"/api/v1/users/42/wallet/spend", // nested with an ID
		"/v1/credit-card/payment",       // token inside compound
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test"+path, 200, `{}`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictUnguardedSurface {
			t.Fatalf("path %s must inventory: %+v", path, entries)
		}
	}
}

func TestEverySpecTokenRecognised(t *testing.T) {
	// The spec's token list, spelled out so a typo in
	// the package map cannot silently drop a class.
	tokens := []string{
		"redeem", "claim", "coupon", "voucher", "reward",
		"bonus", "transfer", "withdraw", "withdrawal",
		"refund", "payout", "balance", "quota", "credit",
		"debit", "giftcard", "cashback", "reserve",
		"inventory", "stock", "invite", "referral",
		"vote", "checkout", "payment", "purchase",
		"topup", "spend", "earn", "points", "wallet",
		"limit",
	}
	for _, tok := range tokens {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/v1/"+tok, 200, `{}`),
		})
		if len(entries) != 1 {
			t.Fatalf("token %q not recognised: %+v", tok, entries)
		}
	}
}

func TestTemplateFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111/wallet/transfer?next=/secret",
			200, `{"amount":1}`),
		ex("alice", "POST",
			"https://api.example.test/v1/users/507f1f77bcf86cd799439011/wallet/transfer",
			200, `{"amount":2}`),
		ex("alice", "POST",
			"https://api.example.test/v1/users/12345/wallet/transfer",
			200, `{"amount":3}`),
	})
	if len(entries) != 1 {
		t.Fatalf("IDs must fold to one entry: %+v", entries)
	}
	if entries[0].Template != "/v1/users/{id}/wallet/transfer" {
		t.Fatalf("template wrong: %s", entries[0].Template)
	}
	if entries[0].Hits != 3 {
		t.Fatalf("hits wrong: %+v", entries[0])
	}
}

func TestTemplateRedactsTokenSegment(t *testing.T) {
	token := "abcdef0123456789abcdef0123456789" // 32-hex token shape
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/redeem/"+token, 200, `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	if strings.Contains(entries[0].Template, token) {
		t.Fatalf("token leaked into template: %s", entries[0].Template)
	}
	if entries[0].Template != "/v1/redeem/{redacted}" {
		t.Fatalf("template wrong: %s", entries[0].Template)
	}
}

func TestSortingLoudFirstThenTemplateMethodVerdict(t *testing.T) {
	body := `{"code":"x"}`
	entries := Analyze([]models.Exchange{
		// Quiet, alphabetically first template.
		ex("alice", "POST", "https://api.example.test/v1/bonus/claim", 200, `{"a":1}`),
		// Loud duplicate, alphabetically last template.
		ex("alice", "POST", "https://api.example.test/v1/wallet/withdraw", 200, body),
		ex("alice", "POST", "https://api.example.test/v1/wallet/withdraw", 200, body),
		// Loud guard verdict, middle template, two methods.
		exH("alice", "PUT", "https://api.example.test/v1/quota", 200, `{}`, captured()),
		exH("alice", "POST", "https://api.example.test/v1/quota", 200, `{}`, captured()),
		// Quiet refused-only.
		ex("alice", "POST", "https://api.example.test/v1/vote", 409, `{}`),
	})
	type want struct{ verdict, template, method string }
	expected := []want{
		{VerdictNoIdempotencyGuard, "/v1/quota", "POST"},
		{VerdictNoIdempotencyGuard, "/v1/quota", "PUT"},
		{VerdictDuplicateSuccess, "/v1/wallet/withdraw", "POST"},
		{VerdictUnguardedSurface, "/v1/bonus/claim", "POST"},
		{VerdictRefusedOnly, "/v1/vote", "POST"},
	}
	if len(entries) != len(expected) {
		t.Fatalf("entries=%+v", entries)
	}
	for i, w := range expected {
		got := want{entries[i].Verdict, entries[i].Template, entries[i].Method}
		if got != w {
			t.Fatalf("entry %d = %+v want %+v (all: %+v)", i, got, w, entries)
		}
	}
}

func TestDeterministicRegardlessOfInputOrder(t *testing.T) {
	body := `{"code":"x"}`
	forward := []models.Exchange{
		exH("bob", "POST", "https://api.example.test/v1/redeem", 200, body, captured()),
		ex("alice", "POST", "https://api.example.test/v1/redeem", 200, body),
		ex("alice", "POST", "https://api.example.test/v1/redeem", 200, body),
		ex("carol", "DELETE", "https://api.example.test/v1/reserve/3", 409, ""),
		ex("alice", "POST", "https://api.example.test/v1/bonus", 200, `{}`),
	}
	reversed := make([]models.Exchange, len(forward))
	for i, e := range forward {
		reversed[len(forward)-1-i] = e
	}
	if a, b := Analyze(forward), Analyze(reversed); !reflect.DeepEqual(a, b) {
		t.Fatalf("order-dependent output:\n%+v\n%+v", a, b)
	}
}

func TestDetailPerVerdictValueFree(t *testing.T) {
	secret := "SECRET-BODY-VALUE"
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.example.test/v1/redeem", 200, secret, captured()),
		exH("alice", "POST", "https://api.example.test/v1/redeem", 200, secret, captured()),
		ex("bob", "POST", "https://api.example.test/v1/bonus", 200, secret),
		ex("carol", "POST", "https://api.example.test/v1/vote", 429, secret),
	})
	if len(entries) != 4 {
		t.Fatalf("want all four verdicts: %+v", entries)
	}
	for _, e := range entries {
		d := e.Detail()
		if strings.Contains(d, secret) {
			t.Fatalf("detail leaked body: %s", d)
		}
		if !strings.Contains(d, "hit(s)") || !strings.Contains(d, "identities") {
			t.Fatalf("detail should carry counts/identities: %s", d)
		}
	}
	// Unknown verdict falls back to the counts sentence.
	odd := Entry{Verdict: "raceguard_future", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(odd.Detail(), "1 hit(s)") {
		t.Fatalf("fallback detail wrong: %s", odd.Detail())
	}
}

func TestEmptyAndUnparseableInput(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
	if out := Analyze([]models.Exchange{}); len(out) != 0 {
		t.Fatalf("empty input: %+v", out)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "://api.example.test/redeem", 200, `{}`),
		ex("alice", "POST", "", 200, `{}`),
		ex("alice", "POST", "https://api.example.test", 200, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("unparseable/pathless URLs must be skipped: %+v", entries)
	}
}

func TestInputsNotMutated(t *testing.T) {
	exchanges := []models.Exchange{
		exH("alice", "post", "https://api.example.test/v1/redeem/9", 200,
			`{"code":"x"}`, captured("content-type")),
		ex("bob", "POST", "https://api.example.test/v1/redeem/9", 409, `{"code":"y"}`),
	}
	before := make([]models.Exchange, len(exchanges))
	copy(before, exchanges)
	_ = Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("inputs mutated:\n%+v\n%+v", exchanges, before)
	}
}
