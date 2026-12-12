package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The 2026-12-12 modules join the roll-up with triage
// discipline: loud verdicts and quiet surface inventory
// in; guard-evidence (refused-only), good news (CSRF
// defence observed) and unjudgeable headerless shapes out.
func TestCollect20261212Modules(t *testing.T) {
	cookie := []models.HeaderRecord{{Name: "cookie", Present: true}}
	exchanges := []models.Exchange{
		// raceguard duplicate success (loud)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/coupons/redeem", RequestBody: `{"code":"X"}`,
			RequestHeaders: []models.HeaderRecord{}},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/coupons/redeem", RequestBody: `{"code":"X"}`,
			RequestHeaders: []models.HeaderRecord{}},
		// raceguard refused-only (excluded)
		{IdentityLabel: "bob", Method: "POST", Status: 409,
			URL: "https://api.example.test/rewards/claim", RequestBody: `{}`},
		// amplify sensitive alias (loud)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/graphql",
			RequestBody: `{"query":"mutation { a: verifyOtp(code:\"1\") { ok } b: verifyOtp(code:\"2\") { ok } c: verifyOtp(code:\"3\") { ok } }"}`},
		// pathnorm canonical refused (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL: "https://api.example.test/admin/users"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test//admin/users"},
		// pathnorm refused variant (excluded)
		{IdentityLabel: "bob", Method: "GET", Status: 404,
			URL: "https://api.example.test//admin/settings"},
		// csrfguard no defence (loud)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/account/email", RequestHeaders: cookie},
		// csrfguard unjudgeable (excluded: headers nil)
		{IdentityLabel: "bob", Method: "DELETE", Status: 200,
			URL: "https://api.example.test/orders/42"},
		// cachepoison unkeyed cacheable (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:            "https://api.example.test/home",
			RequestHeaders: []models.HeaderRecord{{Name: "x-forwarded-host", Present: true}},
			ResponseHeaders: []models.HeaderRecord{
				{Name: "cache-control", Present: true, Value: "public, max-age=300"}}},
		// hpp security duplicated (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id=1&id=2"},
	}
	got := Collect(exchanges, nil)
	byModule := map[string][]Signal{}
	for _, s := range got {
		byModule[s.Module] = append(byModule[s.Module], s)
	}
	for _, m := range []string{"raceguard", "amplify", "pathnorm", "csrfguard", "cachepoison", "hpp"} {
		if len(byModule[m]) == 0 {
			t.Errorf("module %s missing from roll-up: %+v", m, got)
		}
		for _, s := range byModule[m] {
			if Remediation(s.Module, s.Verdict) == "" {
				t.Errorf("no remediation for %s/%s", s.Module, s.Verdict)
			}
		}
	}
	for _, s := range got {
		if s.Verdict == "raceguard_refused_only" || s.Verdict == "pathnorm_variant_refused" || s.Verdict == "hpp_refused_only" ||
			s.Verdict == "csrf_unjudgeable" ||
			s.Verdict == "csrf_defence_observed" {
			t.Errorf("non-triage verdict in roll-up: %+v", s)
		}
	}
}
