package signedurl

import (
	"reflect"
	"strings"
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

// An empty (or whitespace-only) signature value is not a
// capability: nothing was minted, so nothing should be
// inventoried, however long the expiry claims to be.
func TestHardeningEmptySignatureNotSigned(t *testing.T) {
	for _, raw := range []string{
		"https://b.example.test/o?X-Amz-Expires=2592000&X-Amz-Signature=",
		"https://b.example.test/o?X-Amz-Expires=2592000&sig=%20",
		"https://b.example.test/o?Signature",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200, "")}); len(entries) != 0 {
			t.Errorf("%s: empty signature inventoried: %+v", raw, entries)
		}
	}
}

// A duration beyond int64 is still provably over the
// long-lived threshold; it must clamp, not degrade to
// unjudgeable. Same for a paired epoch beyond int64.
func TestHardeningHugeExpiryClampsLongLived(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?X-Amz-Expires=99999999999999999999&X-Amz-Signature=x", 200, ""),
	}))
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds <= LongLivedThreshold {
		t.Fatalf("huge duration = %+v, want long-lived with clamped lifetime", e)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?X-Amz-Date=20260101T000000Z&Expires=99999999999999999999&Signature=x", 200, ""),
	}))
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds <= LongLivedThreshold {
		t.Fatalf("huge paired epoch = %+v, want long-lived with clamped lifetime", e)
	}
}

// Download links in HTML bodies carry &amp; separators and
// JSON bodies often carry escaped slashes / \u0026. Both
// are the same minted URL a browser/client would use.
func TestHardeningEscapedBodyURLs(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/dl", 200,
			`<a href="https://bucket.example.test/o?X-Amz-Expires=2592000&amp;X-Amz-Signature=x">dl</a>`),
	}))
	if e.Verdict != VerdictLongLived {
		t.Fatalf("html-escaped body URL = %+v, want long-lived", e)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/dl", 200,
			`{"url":"https:\/\/bucket.example.test\/o?X-Amz-Expires=2592000&X-Amz-Signature=x"}`),
	}))
	if e.Verdict != VerdictLongLived {
		t.Fatalf("json-escaped body URL = %+v, want long-lived", e)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/dl", 200,
			`{"url":"https://bucket.example.test/o?X-Amz-Expires=2592000\u0026X-Amz-Signature=x"}`),
	}))
	if e.Verdict != VerdictLongLived {
		t.Fatalf("unicode-escaped body URL = %+v, want long-lived", e)
	}
}

// Identity labels are trimmed and empties dropped, as in
// sibling modules.
func TestHardeningIdentityNormalisation(t *testing.T) {
	url := "https://b.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x"
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", url, 200, ""),
		ex("alice", "GET", url, 200, ""),
		ex("", "GET", url, 200, ""),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
}

// A hostile method string must not inject newlines or a
// forged heading into Detail.
func TestHardeningMethodControlChars(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET\n# forged", "https://b.example.test/o?Signature=x", 200, ""),
	}))
	if strings.ContainsAny(e.Detail(), "\n\r") || strings.Contains(e.Method, "#") {
		t.Fatalf("method injection survived: method=%q detail=%q", e.Method, e.Detail())
	}
}

// The same expiry parameter under different spellings
// (case / separator variants) on one endpoint is one
// inventory row, not one per spelling.
func TestHardeningParamSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x", 200, ""),
		ex("alice", "GET", "https://b.example.test/o?x-amz-expires=900&x-amz-signature=y", 200, ""),
		ex("alice", "GET", "https://b.example.test/o?x_amz_expires=900&x_amz_signature=z", 200, ""),
	}))
	if e.Hits != 3 {
		t.Fatalf("hits = %d, want 3 in one entry", e.Hits)
	}
}

// Trailing-dot and default-port spellings of one host are
// the same endpoint.
func TestHardeningHostSpellingGrouping(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://bucket.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x", 200, ""),
		ex("alice", "GET", "https://bucket.example.test./o?X-Amz-Expires=900&X-Amz-Signature=y", 200, ""),
		ex("alice", "GET", "https://bucket.example.test:443/o?X-Amz-Expires=900&X-Amz-Signature=z", 200, ""),
	}))
	if e.Hits != 3 || e.Endpoint != "https://bucket.example.test" {
		t.Fatalf("entry = %+v, want one entry, 3 hits, normalised endpoint", e)
	}
}

// Detail's default branch must not claim a proven
// short lifetime for a verdict it does not know.
func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "https://b.example.test", Verdict: "bogus",
		Param: "X-Amz-Expires", MaxLifetimeSeconds: 2592000, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "proven lifetime") {
		t.Fatalf("unknown verdict claims proven lifetime: %s", e.Detail())
	}
}

// Threshold boundaries are strict: exactly 24h is short,
// exactly 7d is extended, one second over each steps up.
func TestHardeningThresholdBoundaries(t *testing.T) {
	cases := []struct {
		seconds string
		want    string
	}{
		{"0", VerdictShortLived},
		{"86400", VerdictShortLived},
		{"86401", VerdictExtended},
		{"604800", VerdictExtended},
		{"604801", VerdictLongLived},
	}
	for _, tc := range cases {
		e := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://b.example.test/o?X-Amz-Expires="+tc.seconds+"&X-Amz-Signature=x", 200, ""),
		}))
		if e.Verdict != tc.want {
			t.Errorf("expires=%s verdict=%s, want %s", tc.seconds, e.Verdict, tc.want)
		}
	}
}

// Malformed / negative durations and epoch-only expiries
// (past or future) prove nothing offline: unjudgeable,
// never guessed against a wall clock.
func TestHardeningUnprovableExpiries(t *testing.T) {
	for _, raw := range []string{
		"https://b.example.test/o?X-Amz-Expires=abc&X-Amz-Signature=x",
		"https://b.example.test/o?X-Amz-Expires=-2592000&X-Amz-Signature=x",
		"https://b.example.test/o?Expires=1&Signature=x",
		"https://b.example.test/o?Expires=9999999999&Signature=x",
		"https://b.example.test/o?se=2026-01-03T00:00:00Z&sig=x",
		"https://b.example.test/o?st=2026-01-03T00:00:00Z&se=2026-01-01T00:00:00Z&sig=x",
	} {
		e := hardeningOnly(t, Analyze([]models.Exchange{ex("alice", "GET", raw, 200, "")}))
		if e.Verdict != VerdictUnjudgeable || e.MaxLifetimeSeconds != 0 {
			t.Errorf("%s = %+v, want unjudgeable with no proven lifetime", raw, e)
		}
	}
}

// Signature spellings that must count, and lookalikes
// that must not.
func TestHardeningSignatureSpellings(t *testing.T) {
	for _, raw := range []string{
		"https://b.example.test/o?X-Goog-Expires=900&X-Goog-Signature=x",
		"https://b.example.test/o?expires_in=900&sig=x",
		"https://b.example.test/o?X_Amz_Expires=900&X_Amz_Signature=x",
		"https://b.example.test/o?X-Amz%2DExpires=900&X-Amz%2DSignature=x",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200, "")}); len(entries) != 1 {
			t.Errorf("%s: want 1 entry, got %+v", raw, entries)
		}
	}
	for _, raw := range []string{
		"https://b.example.test/o?signal=x&X-Amz-Expires=900",
		"https://b.example.test/o?signature2=x&X-Amz-Expires=900",
		"https://b.example.test/o?X-Amz-Credential=AKIAEXAMPLE&X-Amz-Expires=900",
		"https://b.example.test/o?design=x&expires_in=900",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200, "")}); len(entries) != 0 {
			t.Errorf("%s: unsigned lookalike inventoried: %+v", raw, entries)
		}
	}
}

// Signature values, userinfo, object paths and unrelated
// query values never reach the entry or Detail.
func TestHardeningNoValueLeakage(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://user:passw0rd@bucket.example.test/private/secret-object.pdf?X-Amz-Expires=2592000&X-Amz-Signature=deadbeefcafe&note=also-secret",
			200, ""),
	}))
	for _, leak := range []string{"passw0rd", "secret-object", "deadbeefcafe", "also-secret", "user"} {
		if strings.Contains(e.Detail(), leak) || strings.Contains(e.Endpoint, leak) {
			t.Fatalf("%q leaked: endpoint=%q detail=%q", leak, e.Endpoint, e.Detail())
		}
	}
	if e.Endpoint != "https://bucket.example.test" {
		t.Fatalf("endpoint = %q, want scheme://host only", e.Endpoint)
	}
}

// Cross-host rows never merge; scheme is part of the
// endpoint; aggregation keeps the maximum lifetime and
// every status, whatever the containing exchange's status
// (this is an inventory of minted capability).
func TestHardeningGroupingAndAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x", 200, ""),
		ex("alice", "GET", "https://a.example.test/o?X-Amz-Expires=2592000&X-Amz-Signature=y", 403, ""),
		ex("bob", "GET", "https://b.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x", 500, ""),
		ex("bob", "GET", "http://a.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x", 0, ""),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v, want 3 (host and scheme separate)", entries)
	}
	top := entries[0]
	if top.Endpoint != "https://a.example.test" || top.Verdict != VerdictLongLived ||
		top.MaxLifetimeSeconds != 2592000 || top.Hits != 2 ||
		!reflect.DeepEqual(top.Statuses, []int{200, 403}) {
		t.Fatalf("aggregated entry = %+v, want max lifetime, both hits/statuses", top)
	}
}

// A malformed duration beside a valid paired timestamp
// still proves lifetime via the pair; Azure fractional /
// offset timestamps parse.
func TestHardeningPairedFallbacks(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://b.example.test/o?X-Amz-Expires=abc&X-Amz-Date=20260101T000000Z&Expires=1769817600&Signature=x",
			200, ""),
	}))
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("paired fallback = %+v, want long-lived 2592000", e)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://c.example.test/o?st=2026-01-01T02:00:00%2B02:00&se=2026-01-03T00:00:00.0000000Z&sig=x",
			200, ""),
	}))
	if e.Verdict != VerdictExtended || e.MaxLifetimeSeconds != 172800 {
		t.Fatalf("azure offset/fractional = %+v, want extended 172800", e)
	}
}

// Determinism over repeated runs, input immutability, and
// returned slices independent of later calls.
func TestHardeningDeterminismImmutability(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "post", "https://b.example.test/o?X-Amz-Expires=2592000&X-Amz-Signature=x", 201, ""),
		ex("alice", "GET", "https://a.example.test/o?Signature=y", 200,
			"https://c.example.test/o?sig=z&se=2026-01-03T00:00:00Z"),
		ex("alice", "GET", "https://a.example.test/o?X-Amz-Expires=900&X-Amz-Signature=w", 404, ""),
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
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mallory"
		if again := Analyze(input); again[0].Identities[0] == "mallory" {
			t.Fatalf("returned slices alias internal state")
		}
	}
}
