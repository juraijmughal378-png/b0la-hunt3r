package raceguard

// Hardening tests (2026-12-15). Two tests encode the
// documented contract and currently FAIL on real bugs,
// reported to the parent, not fixed here:
//
//  1. TestHardeningOpaqueIDValuesNeverPrinted —
//     isIDShaped only collapses UUID/ObjectId/numeric
//     segments and models.FoldPathSegment only folds
//     token-shaped ones, so opaque/separator-bearing ID
//     segments (wallet-abcdef-123, a1b2c3d4e5,
//     -123456) print verbatim in Template and Detail(),
//     against the value-free guardrail. Same bug class
//     fixed in chainleak/shadow earlier today.
//  2. TestHardeningCoexistingEntriesDoNotShareSlices —
//     the two loud entries of one group are copies of a
//     shared base Entry, so their Identities/Statuses
//     share backing arrays; mutating one corrupts the
//     other. Same bug class fixed in ratelimit today.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningOnly(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want exactly 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestHardeningOpaqueIDValuesNeverPrinted(t *testing.T) {
	for _, seg := range []string{
		"wallet-abcdef-123", "wallet_abcdef_123",
		"wallet.abcdef.123", "a1b2c3d4e5", "-123456",
	} {
		entry := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test/api/accounts/"+seg+"/redeem", 200, "{}"),
		}))
		if strings.Contains(entry.Template, seg) || strings.Contains(entry.Detail(), seg) {
			t.Errorf("segment %q printed verbatim: template %q detail %q",
				seg, entry.Template, entry.Detail())
		}
		if entry.Template != "/api/accounts/{id}/redeem" {
			t.Errorf("segment %q: template = %q, want /api/accounts/{id}/redeem",
				seg, entry.Template)
		}
	}
}

func TestHardeningCoexistingEntriesDoNotShareSlices(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.test/api/redeem", 200, "{}", captured()),
		exH("alice", "POST", "https://api.test/api/redeem", 201, "{}", captured()),
	})
	if len(entries) != 2 {
		t.Fatalf("want both loud verdicts, got %+v", entries)
	}
	entries[0].Identities[0] = "MUTATED"
	entries[0].Statuses[0] = 999
	if entries[1].Identities[0] == "MUTATED" || entries[1].Statuses[0] == 999 {
		t.Fatalf("entries share slice backing arrays: %+v", entries)
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	cases := []struct {
		status  int
		verdict string // "" means no entry
	}{
		{-1, ""}, {0, ""}, {99, ""}, {100, ""}, {199, ""},
		{200, VerdictUnguardedSurface}, {201, VerdictUnguardedSurface},
		{204, VerdictUnguardedSurface}, {299, VerdictUnguardedSurface},
		{300, ""}, {301, ""}, {302, ""}, {307, ""}, {399, ""},
		{400, VerdictRefusedOnly}, {401, VerdictRefusedOnly},
		{403, VerdictRefusedOnly}, {404, VerdictRefusedOnly},
		{409, VerdictRefusedOnly}, {422, VerdictRefusedOnly},
		{429, VerdictRefusedOnly}, {499, VerdictRefusedOnly},
		{500, ""}, {503, ""}, {600, ""},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test/api/redeem", tc.status, "{}"),
		})
		if tc.verdict == "" {
			if len(entries) != 0 {
				t.Errorf("status %d: want no entry, got %+v", tc.status, entries)
			}
			continue
		}
		entry := hardeningOnly(t, entries)
		if entry.Verdict != tc.verdict || entry.Hits != 1 {
			t.Errorf("status %d: %+v, want verdict %s hits 1", tc.status, entry, tc.verdict)
		}
		wantSuccesses := 0
		if tc.status >= 200 && tc.status <= 299 {
			wantSuccesses = 1
		}
		if entry.Successes != wantSuccesses {
			t.Errorf("status %d: successes = %d, want %d", tc.status, entry.Successes, wantSuccesses)
		}
	}
}

func TestHardeningDuplicateCountingExact(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "https://api.test/api/redeem", 200, `{"a":1}`),
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"a":1}`),
		ex("alice", "POST", "https://api.test/api/redeem", 201, `{"a":1}`),
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"a":1}`),
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"a":2}`),
		ex("alice", "POST", "https://api.test/api/redeem", 409, `{"a":1}`),
		ex("carol", "POST", "https://api.test/api/redeem", 403, `{"a":1}`),
	})
	entry := hardeningOnly(t, entries)
	if entry.Verdict != VerdictDuplicateSuccess || !entry.Loud {
		t.Fatalf("entry = %+v, want loud duplicate success", entry)
	}
	if entry.Hits != 7 || entry.Successes != 5 || entry.MaxDuplicates != 3 {
		t.Fatalf("hits/successes/maxDup = %d/%d/%d, want 7/5/3",
			entry.Hits, entry.Successes, entry.MaxDuplicates)
	}
	if !reflect.DeepEqual(entry.Identities, []string{"alice", "bob", "carol"}) {
		t.Fatalf("identities = %v, want sorted deduped", entry.Identities)
	}
	if !reflect.DeepEqual(entry.Statuses, []int{200, 201, 403, 409}) {
		t.Fatalf("statuses = %v, want sorted deduped", entry.Statuses)
	}
	if entry.HeadersCaptured {
		t.Fatalf("headers never captured but HeadersCaptured = true")
	}
}

func TestHardeningBodyByteIdentity(t *testing.T) {
	// Whitespace, key order and case differences are
	// different bodies: no duplicate.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"a":1,"b":2}`),
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"b":2,"a":1}`),
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"a": 1,"b":2}`),
		ex("alice", "POST", "https://api.test/api/redeem", 200, `{"A":1,"b":2}`),
	})
	entry := hardeningOnly(t, entries)
	if entry.Verdict != VerdictUnguardedSurface || entry.MaxDuplicates != 1 {
		t.Fatalf("near-identical bodies: %+v, want surface with maxDup 1", entry)
	}
	// Byte-identical unicode body duplicates.
	body := `{"note":"héllo-✓"}`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/redeem", 200, body),
		ex("alice", "POST", "https://api.test/api/redeem", 200, body),
	})
	entry = hardeningOnly(t, entries)
	if entry.Verdict != VerdictDuplicateSuccess || entry.MaxDuplicates != 2 {
		t.Fatalf("identical unicode bodies: %+v, want duplicate maxDup 2", entry)
	}
}

func TestHardeningGuardHeaderForms(t *testing.T) {
	suppressing := []string{
		"Idempotency-Key", "IDEMPOTENCY-KEY", "idempotency-key",
		"X-Idempotency-Key", "x-IDEMPOTENCY-key",
		"If-Match", "IF-MATCH", "If-Unmodified-Since", "if-unmodified-since",
	}
	for _, name := range suppressing {
		entries := Analyze([]models.Exchange{
			exH("alice", "POST", "https://api.test/api/redeem", 200, "{}",
				captured(name)),
		})
		entry := hardeningOnly(t, entries)
		if entry.Verdict != VerdictUnguardedSurface {
			t.Errorf("guard header %q: verdict = %s, want surface", name, entry.Verdict)
		}
	}
	// Whitespace-padded spellings are not guards: padding
	// is invalid in a field name (leading space is the
	// obsolete folding shape), so a strict server ignores
	// the header and the loud verdict must stand — see
	// hasGuardHeader. Pinning this guards against the
	// trimming in models.HasHeader (wave-17 lookup
	// semantics) silently suppressing the signal.
	notGuards := []string{
		"Idempotency", "X-Idempotency", "Idempotency-Key-Extra",
		"If-None-Match", "If-Modified-Since", "If-Range",
		" Idempotency-Key", "Idempotency-Key ",
	}
	for _, name := range notGuards {
		entries := Analyze([]models.Exchange{
			exH("alice", "POST", "https://api.test/api/redeem", 200, "{}",
				captured(name)),
		})
		entry := hardeningOnly(t, entries)
		if entry.Verdict != VerdictNoIdempotencyGuard || !entry.Loud {
			t.Errorf("non-guard header %q: verdict = %s, want loud no-guard", name, entry.Verdict)
		}
	}
	// Present=false is not a guard, and a guard header's
	// recorded value never reaches Detail.
	secret := "canary-" + "value-12345"
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.test/api/redeem", 200, "{}",
			[]models.HeaderRecord{{Name: "Idempotency-Key", Present: false, Value: secret}}),
	})
	entry := hardeningOnly(t, entries)
	if entry.Verdict != VerdictNoIdempotencyGuard {
		t.Fatalf("Present=false guard: verdict = %s, want no-guard", entry.Verdict)
	}
	if strings.Contains(entry.Detail(), secret) {
		t.Fatalf("header value leaked into Detail: %q", entry.Detail())
	}
}

func TestHardeningRaceTokenBoundaries(t *testing.T) {
	prone := []string{
		"/api/redeem", "/api/REDEEM", "/api/Redeem",
		"/api/redeem-now", "/api/now-redeem", "/api/now_redeem",
		"/api/gift-card", "/api/gift_card", "/api/giftCard",
		"/api/top-up", "/api/top_up", "/api/topUp",
		"/api/%72edeem", // percent-encoded 'r' decodes in Path
		"/redeem/123/confirm",
	}
	for _, path := range prone {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test"+path, 200, "{}"),
		})
		if len(entries) != 1 {
			t.Errorf("path %q: want 1 entry, got %+v", path, entries)
		}
	}
	notProne := []string{
		"/api/redeem.json", "/api/redeem2", "/api/2redeem",
		"/api/likely", "/api/like", "/api/likeness",
		"/api/balanced", "/api/walletx", "/api/xwallet",
		"/api/redeemcoupon", // camel compound not split (documented forms only)
		"/api/%2572edeem",   // double-encoded stays encoded
		"/api/foo?action=redeem",
		"/api/foo#redeem",
	}
	for _, path := range notProne {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test"+path, 200, "{}"),
		})
		if len(entries) != 0 {
			t.Errorf("path %q: want no entry, got %+v", path, entries)
		}
	}
	// Race token in the host alone is not a race-prone path.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://redeem.example.test/api/foo", 200, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("host token: want no entry, got %+v", entries)
	}
}

func TestHardeningMethodBoundaries(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "post", "Put", "pAtCh", "delete"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.test/api/redeem", 200, "{}"),
		})
		entry := hardeningOnly(t, entries)
		if entry.Method != strings.ToUpper(method) {
			t.Errorf("method %q: entry method = %q", method, entry.Method)
		}
	}
	// Wave 52 pin change: padded methods (" post",
	// "POST ") now normalise like every sibling module
	// instead of being dropped; see
	// TestWave52IdentityAndMethodPaddingAggregate.
	for _, method := range []string{"GET", "HEAD", "OPTIONS", "TRACE", "CONNECT", ""} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.test/api/redeem", 200, "{}"),
		})
		if len(entries) != 0 {
			t.Errorf("method %q: want no entry, got %+v", method, entries)
		}
	}
}

func TestHardeningSecretsNeverInTemplateOrDetail(t *testing.T) {
	secret := "canary-" + "value-12345"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://user:"+secret+"@api.test/api/redeem?code="+secret+"#"+secret,
			200, `{"code":"`+secret+`"}`),
		ex("alice", "POST",
			"https://api.test/api/redeem?code=other",
			200, `{"code":"`+secret+`"}`),
	})
	for _, entry := range entries {
		if strings.Contains(entry.Template, secret) ||
			strings.Contains(entry.Detail(), secret) ||
			strings.Contains(fmt.Sprintf("%+v", entry), secret) {
			t.Fatalf("secret leaked: %+v detail %q", entry, entry.Detail())
		}
	}
	// Email-shaped segment folds to {redacted}.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/users/alice@example.test/redeem", 200, "{}"),
	}))
	if entry.Template != "/api/users/{redacted}/redeem" {
		t.Fatalf("email segment template = %q", entry.Template)
	}
}

func TestHardeningRefusedOnlyMixedGroups(t *testing.T) {
	// All 4xx: refused only, no successes, no duplicates.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/redeem", 403, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 429, "{}"),
		ex("bob", "POST", "https://api.test/api/redeem", 409, "{}"),
	}))
	if entry.Verdict != VerdictRefusedOnly || entry.Loud ||
		entry.Hits != 3 || entry.Successes != 0 || entry.MaxDuplicates != 0 {
		t.Fatalf("all-refused group: %+v", entry)
	}
	// One 5xx clears refused-only evidence entirely.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/redeem", 403, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 500, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("403+500: want no entry, got %+v", entries)
	}
	// Captured headers only on the refused hit: served
	// hit is unjudgeable, surface entry, HeadersCaptured
	// still reports the group's capture honestly.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.test/api/redeem", 403, "{}", captured()),
		ex("alice", "POST", "https://api.test/api/redeem", 200, "{}"),
	}))
	if entry.Verdict != VerdictUnguardedSurface || !entry.HeadersCaptured {
		t.Fatalf("captured-only-on-refused: %+v", entry)
	}
}

func TestHardeningIdentityLabelSemantics(t *testing.T) {
	// Pinned current semantics (ambiguous, not asserted
	// as contract): labels compare exactly, so Alice and
	// alice are distinct identities and the empty label
	// is an identity of its own.
	entries := Analyze([]models.Exchange{
		ex("Alice", "POST", "https://api.test/api/redeem", 200, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	entry := hardeningOnly(t, entries)
	if entry.Verdict != VerdictUnguardedSurface || entry.MaxDuplicates != 1 {
		t.Fatalf("case-variant labels: %+v, want surface maxDup 1", entry)
	}
	entries = Analyze([]models.Exchange{
		ex("", "POST", "https://api.test/api/redeem", 200, "{}"),
		ex("", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	entry = hardeningOnly(t, entries)
	if entry.Verdict != VerdictDuplicateSuccess || entry.MaxDuplicates != 2 {
		t.Fatalf("empty label duplicates: %+v", entry)
	}
}

func TestHardeningDeterministicConcurrentImmutable(t *testing.T) {
	input := []models.Exchange{
		exH("bob", "POST", "https://api.test/api/wallet/42/withdraw", 200, "{}", captured()),
		exH("alice", "POST", "https://api.test/api/redeem", 200, `{"a":1}`, captured()),
		exH("alice", "POST", "https://api.test/api/redeem", 200, `{"a":1}`, captured()),
		ex("alice", "DELETE", "https://api.test/api/coupon/7", 403, ""),
		ex("carol", "PUT", "https://api.test/api/quota", 200, "{}"),
		ex("carol", "GET", "https://api.test/api/quota", 200, "{}"),
	}
	snapshot := make([]models.Exchange, len(input))
	for i, e := range input {
		snapshot[i] = e
		if e.RequestHeaders != nil {
			snapshot[i].RequestHeaders = append([]models.HeaderRecord{}, e.RequestHeaders...)
		}
	}
	baseline := Analyze(input)
	if len(baseline) == 0 {
		t.Fatal("baseline empty")
	}
	// Reversed input, identical output.
	reversed := make([]models.Exchange, len(input))
	for i, e := range input {
		reversed[len(input)-1-i] = e
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed input differs:\n got %+v\nwant %+v", got, baseline)
	}
	// Concurrent Analyze on the same input.
	var wg sync.WaitGroup
	errs := make(chan string, 32)
	for w := 0; w < 32; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if got := Analyze(input); !reflect.DeepEqual(got, baseline) {
					errs <- fmt.Sprintf("concurrent result differs: %+v", got)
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
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated:\n got %+v\nwant %+v", input, snapshot)
	}
	// Nil and empty both yield a non-nil empty slice.
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(nil) = %+v, want non-nil empty", got)
	}
	if got := Analyze([]models.Exchange{}); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(empty) = %+v, want non-nil empty", got)
	}
}

func TestHardeningDetailCountsAndUnknownVerdict(t *testing.T) {
	entry := Entry{
		Template: "/api/redeem", Method: "POST",
		Verdict: VerdictDuplicateSuccess, Loud: true,
		Identities: []string{"alice", "bob"}, Hits: 5,
		Successes: 4, MaxDuplicates: 3, Statuses: []int{200, 409},
	}
	detail := entry.Detail()
	for _, want := range []string{"up to 3 times", "5 hit(s)", "4 success(es)",
		"alice, bob", "200,409", "signal only"} {
		if !strings.Contains(detail, want) {
			t.Errorf("Detail missing %q: %q", want, detail)
		}
	}
	unknown := entry
	unknown.Verdict = "something_else"
	if got := unknown.Detail(); !strings.Contains(got, "5 hit(s)") ||
		strings.Contains(got, "signal only") {
		t.Errorf("unknown verdict Detail = %q, want bare counts line", got)
	}
}

func TestHardeningVolumeCounts(t *testing.T) {
	const n = 20000
	input := make([]models.Exchange, 0, n)
	for i := 0; i < n; i++ {
		input = append(input, ex("alice", "POST",
			"https://api.test/api/redeem", 200, `{"code":"same"}`))
	}
	entry := hardeningOnly(t, Analyze(input))
	if entry.Hits != n || entry.Successes != n || entry.MaxDuplicates != n {
		t.Fatalf("volume duplicate: %+v, want hits/successes/maxDup %d", entry, n)
	}
	// Distinct bodies at volume: no duplicate verdict.
	input = input[:0]
	for i := 0; i < n; i++ {
		input = append(input, ex("alice", "POST",
			"https://api.test/api/redeem", 200, fmt.Sprintf(`{"code":%d}`, i)))
	}
	entry = hardeningOnly(t, Analyze(input))
	if entry.Verdict != VerdictUnguardedSurface || entry.MaxDuplicates != 1 ||
		entry.Hits != n || entry.Successes != n {
		t.Fatalf("volume distinct: %+v", entry)
	}
}
