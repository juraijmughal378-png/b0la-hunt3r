package raceguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: secret-shaped identity labels,
// lookalike splitting (identity/method/token/host),
// host canonicalisation, template leakage shapes,
// colon/fullwidth race-token forms, method tunnelling.

func TestH19SecretIdentityLabelsNeverPrinted(t *testing.T) {
	for _, label := range []string{
		"sk-live-FAKESECRETVALUE1",
		"alice:sk-live-FAKESECRETVALUE1",
		"alice/sk-live-FAKESECRETVALUE1",
		"ghp_FAKESECRETVALUE123456",
		"alice@example.test",
	} {
		entries := Analyze([]models.Exchange{
			ex(label, "POST", "https://api.test/api/redeem", 200, "{}"),
			ex(label, "POST", "https://api.test/api/redeem", 200, "{}"),
		})
		e := hardeningOnly(t, entries)
		joined := strings.Join(e.Identities, ",") + e.Detail()
		if strings.Contains(joined, "FAKESECRETVALUE") ||
			strings.Contains(joined, "alice@example.test") {
			t.Errorf("label %q leaked: %q", label, joined)
		}
		// The same secret label twice is still one
		// identity for duplicate counting.
		if e.Verdict != VerdictDuplicateSuccess || e.MaxDuplicates != 2 {
			t.Errorf("label %q: want duplicate x2, got %+v", label, e)
		}
	}
	// Two different secret labels must not merge under
	// the redaction placeholder into a fabricated
	// duplicate.
	entries := Analyze([]models.Exchange{
		ex("sk-live-FAKESECRETAAAA1111", "POST", "https://api.test/api/redeem", 200, "{}"),
		ex("sk-live-FAKESECRETBBBB2222", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict == VerdictDuplicateSuccess || e.MaxDuplicates != 1 {
		t.Fatalf("distinct secret labels merged: %+v", e)
	}
	if len(e.Identities) != 2 {
		t.Fatalf("want 2 redacted identities, got %q", e.Identities)
	}
}

func TestH19LookalikeIdentityAndMethodAggregate(t *testing.T) {
	// Fullwidth, Cyrillic-homoglyph and variation-
	// selector spellings of alice are one identity;
	// fullwidth POST is POST.
	entries := Analyze([]models.Exchange{
		ex("ａｌｉｃｅ", "ＰＯＳＴ", "https://api.test/api/redeem", 200, "{}"),
		ex("аlice", "POST", "https://api.test/api/redeem", 200, "{}"),
		ex("alice\ufe0f", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess || e.MaxDuplicates != 3 {
		t.Fatalf("lookalike spellings split duplicates: %+v", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
}

func TestH19HostCanonicalisationAndLeakage(t *testing.T) {
	// Leading-zero ports and fullwidth/multi-dot hosts
	// are the same authority.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test:0443/api/redeem", 200, "{}"),
		ex("alice", "POST", "https://ａｐｉ.test../api/redeem", 200, "{}"),
		ex("alice", "POST", "https://api.test:8443/api/redeem", 200, "{}"),
		ex("alice", "POST", "https://api.test:08443/api/redeem", 200, "{}"),
	})
	dups := 0
	for _, e := range entries {
		if e.Verdict == VerdictDuplicateSuccess && e.MaxDuplicates == 2 {
			dups++
		}
	}
	if len(entries) != 2 || dups != 2 {
		t.Fatalf("host spellings split groups: %+v", entries)
	}
	// Out-of-range port is a malformed recording, not
	// an endpoint.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test:99999/api/redeem", 200, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("out-of-range port minted entry: %+v", entries)
	}
	// Token-shaped subdomain never prints.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://sk-live-FAKESECRETVALUE1.example.test/api/redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if strings.Contains(e.Host+e.Detail(), "FAKESECRETVALUE") {
		t.Fatalf("token subdomain leaked: %+v", e)
	}
}

func TestH19TemplateLeakageShapes(t *testing.T) {
	cases := []struct{ path, secret string }{
		{"/api/redeem/{sk-live-FAKESECRETVALUE1}", "FAKESECRETVALUE"},
		{"/api/user:hunter2secretvalue/redeem", "hunter2secretvalue"},
		{"/api/password=FAKESECRETVALUE1/redeem", "FAKESECRETVALUE"},
		{"/api/redeem/" + strings.Repeat("x", 500), strings.Repeat("x", 200)},
		{"/api/redeem/evil%0aFAKE", "\n"},
		{"/api/redeem/evil\u202egnp", "\u202e"},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test"+tc.path, 200, "{}"),
		})
		if len(entries) != 1 {
			t.Errorf("path %q: want 1 entry, got %+v", tc.path, entries)
			continue
		}
		e := entries[0]
		if strings.Contains(e.Template+e.Detail(), tc.secret) {
			t.Errorf("path %q leaked %q via template %q", tc.path, tc.secret, e.Template)
		}
	}
}

func TestH19ColonAndFullwidthRaceTokens(t *testing.T) {
	prone := []string{
		"/api/coupons/42:redeem", // Google colon custom method
		"/api/ｒｅｄｅｅｍ",            // fullwidth token
		"/api/coupon:redeem",
	}
	for _, path := range prone {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test"+path, 200, "{}"),
		})
		if len(entries) != 1 {
			t.Errorf("path %q: want 1 entry, got %+v", path, entries)
		}
	}
	// Exact-token design stays: plurals and lookalikes
	// are not race tokens (pinned by
	// TestNonRaceEndpointsIgnored).
	notProne := []string{
		"/api/status", "/api/address", "/api/business",
		"/api/likely", "/api/redeem.json", "/api/balances",
		"/api/en:us",
	}
	for _, path := range notProne {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.test"+path, 200, "{}"),
		})
		if len(entries) != 0 {
			t.Errorf("path %q: want no entry, got %+v", path, entries)
		}
	}
}

func TestH19HandBuiltDetailDoesNotLeak(t *testing.T) {
	e := Entry{Host: "https://sk-live-FAKESECRETVALUE1.example.test",
		Template: "/api/redeem/evil\nFAKE", Method: "POST",
		Verdict: VerdictDuplicateSuccess, Loud: true,
		Identities: []string{"sk-live-FAKESECRETVALUE1", "alice@example.test"},
		Hits:       2, Successes: 2, MaxDuplicates: 2, Statuses: []int{200}}
	d := e.Detail()
	if strings.Contains(d, "FAKESECRETVALUE") ||
		strings.Contains(d, "alice@example.test") ||
		strings.Contains(d, "\n") {
		t.Fatalf("hand-built Detail leaked: %q", d)
	}
}

func TestH19MethodTunnelling(t *testing.T) {
	// GET tunnelling POST via _method is a mutating
	// redeem; two identical successes are duplicates.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/api/redeem?_method=POST", 200, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess || e.Method != "POST" {
		t.Fatalf("tunnelled POST missed/split: %+v", entries)
	}
	// POST tunnelling DELETE groups with real DELETE.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/coupon/42?_method=DELETE", 200, "{}"),
		ex("alice", "DELETE", "https://api.test/api/coupon/43", 200, "{}"),
	})
	e = hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess || e.Method != "DELETE" {
		t.Fatalf("tunnelled DELETE missed/split: %+v", entries)
	}
	// Safe/junk overrides stay read-only.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/api/redeem?_method=GET", 200, "{}"),
		ex("alice", "GET", "https://api.test/api/redeem?_method=JUNK", 200, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("safe override inventoried: %+v", entries)
	}
}
