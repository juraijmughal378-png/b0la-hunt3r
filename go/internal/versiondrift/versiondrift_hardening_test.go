package versiondrift

// Hardening tests, 2026-12-15. One failing test encodes a
// real bug, reported not fixed:
//
//   - TestHardeningVariantOrderNumeric: variantRank orders
//     numeric versions by raw string, so v10 sorts before
//     v2 and v2.10 before v2.9, contradicting the
//     documented oldest-first reporting order.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func variantNames(f Family) []string {
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	return names
}

func TestHardeningStatusBoundaries(t *testing.T) {
	// Success is exactly 200-299, refusal exactly
	// 401/403/404; everything else is hits-only and can
	// neither open a variant nor refuse for the family.
	for _, status := range []int{-1, 0, 100, 199, 300, 301, 400, 405, 409, 422, 429, 500, 503} {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/v1/users/4", status),
			ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		}))
		if f.Verdict != VerdictUniform {
			t.Errorf("status %d: verdict = %s, want uniform (not a success)", status, f.Verdict)
		}
		for _, v := range f.Variants {
			if v.Name == "v1" && (v.Successes != 0 || v.Refusals != 0 || v.Hits != 1) {
				t.Errorf("status %d: v1 = %+v, want hits-only", status, v)
			}
		}
	}
	for _, status := range []int{200, 201, 204, 299} {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/v1/users/4", status),
			ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		}))
		if f.Verdict != VerdictAsymmetry {
			t.Errorf("status %d: verdict = %s, want asymmetry", status, f.Verdict)
		}
	}
	for _, status := range []int{401, 403, 404} {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/v1/users/4", 200),
			ex("alice", "GET", "http://lab/api/v2/users/4", status),
		}))
		if f.Verdict != VerdictAsymmetry {
			t.Errorf("refusal %d: verdict = %s, want asymmetry", status, f.Verdict)
		}
	}
	// A variant that both served and refused is not open,
	// even with extra 500s; Detail lists it as refusing.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1/users/4", 403),
		ex("alice", "GET", "http://lab/api/v1/users/4", 500),
		ex("alice", "GET", "http://lab/api/v2/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s, want asymmetry via v2", f.Verdict)
	}
	if d := f.Detail(); !strings.Contains(d, "v1 refuse") || !strings.Contains(d, "v2 serve") {
		t.Fatalf("detail = %q, want v1 refusing and v2 open", d)
	}
}

func TestHardeningVersionSpellings(t *testing.T) {
	// Case-insensitive version segments merge into one
	// variant; percent-encoded spelling decodes too.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/V2/users/4", 403),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/%76%32/users/4", 403),
		ex("alice", "GET", "http://lab/api/BETA/users/4", 200),
		ex("alice", "GET", "http://lab/api/Legacy/users/4", 200),
	}))
	if got := strings.Join(variantNames(f), ","); got != "legacy,beta,v2" {
		t.Fatalf("variants = %s, want legacy,beta,v2", got)
	}
	for _, v := range f.Variants {
		if v.Name == "v2" && v.Hits != 3 {
			t.Fatalf("v2 hits = %d, want 3 merged spellings", v.Hits)
		}
	}
	// Near-miss segments are route words, not versions:
	// each stays in the template and no family forms.
	// (Wave 6A superseded two former near-misses:
	// version2 and v2.7.1 are versions now, matching the
	// zombieapi glued/semver rule — see
	// TestWave6AGluedAndSemverVersions.)
	for _, seg := range []string{"v2beta", "beta2", "legacy-api", "v", "v2.", "alpha", "stable"} {
		families := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/"+seg+"/users/4", 200),
			ex("alice", "GET", "http://lab/api/users/4", 403),
		})
		if len(families) != 0 {
			t.Errorf("segment %q treated as version: %+v", seg, families)
		}
	}
	// Version word in query, fragment or host never counts.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://v2.lab/api/users/4?version=v1#/v3", 200),
		ex("alice", "GET", "http://lab/api/users/4", 403),
	})
	if len(families) != 0 {
		t.Fatalf("query/host version counted: %+v", families)
	}
}

func TestHardeningFirstVersionSegmentOnly(t *testing.T) {
	// Only the first version segment is the variant; a
	// later one stays in the template.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/teams/v2/members", 200),
		ex("alice", "GET", "http://lab/api/v2/teams/v2/members", 403),
	}))
	if f.Template != "/api/teams/v2/members" {
		t.Fatalf("template = %s, want second v2 kept", f.Template)
	}
	// Version after an ID still marks the variant.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42/v1/profile", 200),
		ex("alice", "GET", "http://lab/api/users/42/v2/profile", 403),
	}))
	if f.Template != "/api/users/{id}/profile" || f.Verdict != VerdictAsymmetry {
		t.Fatalf("family = %+v", f)
	}
	// Root-only variants share the "/" family.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/v1", 200),
		ex("alice", "GET", "http://lab/", 403),
	}))
	if f.Template != "/" || strings.Join(variantNames(f), ",") != "unversioned,v1" {
		t.Fatalf("root family = %+v", f)
	}
}

func TestHardeningVariantOrderNumeric(t *testing.T) {
	// Documented oldest-first order must be numeric:
	// v2 before v10, v2.9 before v2.10.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v10/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2.10/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2.9/users/4", 200),
	}))
	if got := strings.Join(variantNames(f), ","); got != "v2,v2.9,v2.10,v10" {
		t.Fatalf("variant order = %s, want v2,v2.9,v2.10,v10 (oldest first)", got)
	}
}

func TestHardeningIDCollapsingAndValueHygiene(t *testing.T) {
	// Numeric (incl. leading zeros), UUID both casings,
	// ObjectId, opaque and separator IDs collapse; token
	// and email segments fold; secrets never recorded.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://user:s3cr3tpass@lab/api/v1/wallets/wallet-abcdef-123?token=qsecret#frag", 200),
		ex("alice", "GET", "http://lab/api/v2/wallets/a1b2c3d4e5", 403),
		ex("alice", "GET", "http://lab/api/v1/users/0042", 200),
		ex("alice", "GET", "http://lab/api/v2/users/42", 403),
		ex("alice", "GET", "http://lab/api/v1/users/550E8400-E29B-41D4-A716-446655440000", 200),
		ex("alice", "GET", "http://lab/api/v2/users/507f1f77bcf86cd799439011", 403),
		ex("alice", "GET", "http://lab/api/v1/reset/0123456789abcdef0123456789abcdef", 200),
		ex("alice", "GET", "http://lab/api/v2/reset/fedcba9876543210fedcba9876543210", 403),
	})
	if len(families) != 3 {
		t.Fatalf("families = %+v, want wallets/users/reset", families)
	}
	rendered := ""
	for _, fam := range families {
		rendered += fam.Template + fam.Detail()
	}
	for _, secret := range []string{"s3cr3tpass", "qsecret", "wallet-abcdef-123", "a1b2c3d4e5", "0123456789abcdef0123456789abcdef", "550E8400", "507f1f77"} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("secret %q leaked into %q", secret, rendered)
		}
	}
	// Concrete IDs aggregate onto one template per family.
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/0042", 200),
		ex("alice", "GET", "http://lab/api/v2/users/42", 403),
	})
	if len(families) != 1 || families[0].Template != "/api/users/{id}" {
		t.Fatalf("families = %+v", families)
	}
}

func TestHardeningAggregationDeterminismImmutability(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "get", "http://lab/api/v1/docs/9", 200),
		ex("alice", "GET", "http://lab/api/v1/docs/9", 200),
		ex("alice", "get", "http://lab/api/v1/docs/9", 200),
		ex("alice", "DELETE", "http://lab/api/v2/docs/9", 403),
		ex("", "GET", "http://lab/api/v2/docs/9", 403),
		ex("alice", "GET", "http://lab/api/v1/aaa", 200),
		ex("alice", "GET", "http://lab/api/v2/aaa", 200),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatal("input mutated")
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	reversed := append([]models.Exchange{}, input...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, first)
	}
	// Method case normalised and deduplicated; identities
	// sorted, empty label kept as its own identity.
	var docs Family
	for _, fam := range first {
		if fam.Template == "/api/docs/{id}" {
			docs = fam
		}
	}
	for _, v := range docs.Variants {
		if v.Name == "v1" {
			if v.Hits != 3 || strings.Join(v.Methods, ",") != "GET" ||
				strings.Join(v.Identities, ",") != "alice,bob" {
				t.Fatalf("v1 = %+v", v)
			}
		}
		if v.Name == "v2" && strings.Join(v.Identities, ",") != ",alice" {
			t.Fatalf("v2 identities = %q, want empty label kept", v.Identities)
		}
	}
	// Mutating a returned family must not poison re-runs.
	first[0].Variants[0].Identities[0] = "MUTATED"
	if got := Analyze(input); reflect.DeepEqual(got, first) {
		t.Fatal("returned slices alias internal state")
	}
}

func TestHardeningEmptyAndHostileInputs(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input = %+v, want non-nil empty", got)
	}
	if got := Analyze([]models.Exchange{}); got == nil || len(got) != 0 {
		t.Fatalf("empty input = %+v, want non-nil empty", got)
	}
	// Junk URLs, empty URL and host-only URLs: no panic,
	// single unversioned family omitted.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "", 200),
		ex("alice", "GET", "http://[::1", 200),
		ex("alice", "GET", "http://lab", 403),
		ex("alice", "GET", "://bad url", 200),
	})
	if len(families) != 0 {
		t.Fatalf("junk URLs formed families: %+v", families)
	}
	// Relative paths and slash noise normalise together.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api//v1//users/4/", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
	}))
	if f.Template != "/api/users/{id}" {
		t.Fatalf("template = %s", f.Template)
	}
	// Volume: exact counts at scale.
	big := []models.Exchange{}
	for i := 0; i < 1000; i++ {
		big = append(big, ex("alice", "GET", "http://lab/api/v1/users/4", 200))
		big = append(big, ex("alice", "GET", "http://lab/api/v2/users/4", 403))
	}
	f = only(t, Analyze(big))
	for _, v := range f.Variants {
		if v.Hits != 1000 {
			t.Fatalf("variant %s hits = %d, want 1000", v.Name, v.Hits)
		}
	}
}
