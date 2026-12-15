package zombieapi

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Tests encoding the
// documented contract that currently FAIL are real bugs,
// reported to the parent, not fixed here:
//   - deprecated evidence on a never-served (404/500)
//     family still verdicts zombie_deprecated_served;
//   - versionRank minor >= 100 outranks the next major
//     (v2.101 ranks above v3);
//   - legacy and beta share rank 0, so oldest is
//     map-order dependent;
//   - non-production host sprawl counts error-only
//     traffic on both hosts as "served".

func TestHardeningDeprecatedRequiresServed(t *testing.T) {
	for _, status := range []int{0, 199, 300, 401, 403, 404, 500} {
		entries := Analyze([]models.Exchange{
			exHeaders("alice", "GET", "https://api.example.test/v1/dead", status,
				[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		})
		if len(entries) != 0 {
			t.Errorf("status %d deprecated-only = %+v, want no served verdict", status, entries)
		}
	}
	// One success among refusals is served.
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/dead", 404,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("alice", "GET", "https://api.example.test/v1/dead", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("mixed deprecated = %+v", entries)
	}
}

func TestHardeningVersionRankMinorOverflow(t *testing.T) {
	if versionRank("v2.101") >= versionRank("v3") {
		t.Errorf("v2.101 rank %d >= v3 rank %d", versionRank("v2.101"), versionRank("v3"))
	}
	if versionRank("v2.100") >= versionRank("v3") {
		t.Errorf("v2.100 rank %d >= v3 rank %d", versionRank("v2.100"), versionRank("v3"))
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2.101/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Oldest != "v2.101" || entries[0].Newest != "v3" {
		t.Fatalf("entries=%+v, want oldest v2.101 newest v3", entries)
	}
}

func TestHardeningLegacyBetaDeterministicOldest(t *testing.T) {
	// Legacy predates beta: oldest must be legacy every
	// run, not map-order dependent.
	for i := 0; i < 100; i++ {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/beta/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/legacy/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(entries) != 1 || entries[0].Oldest != "legacy" {
			t.Fatalf("run %d entries=%+v, want oldest legacy", i, entries)
		}
	}
}

func TestHardeningNonProdRequiresServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/widgets", 500, "{}"),
		ex("alice", "GET", "https://staging.api.example.test/v2/widgets", 404, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("error-only host sprawl = %+v, want none served", entries)
	}
}

func TestHardeningStatusBoundariesOldVersion(t *testing.T) {
	for _, status := range []int{200, 201, 204, 299} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/things", status, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
			t.Errorf("old status %d entries=%+v", status, entries)
		}
	}
	for _, status := range []int{-1, 0, 199, 300, 401, 403, 404, 500} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/things", status, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(entries) != 0 {
			t.Errorf("old status %d entries=%+v, want none", status, entries)
		}
	}
	// Numeric version order: v2 oldest vs v10.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v10/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Oldest != "v2" || entries[0].Newest != "v10" {
		t.Fatalf("v2/v10 entries=%+v", entries)
	}
}

func TestHardeningDeprecatedEvidenceShapes(t *testing.T) {
	// Header name case-insensitive; Present=false is not evidence.
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/a", 200,
			[]models.HeaderRecord{{Name: "DEPRECATION", Present: true}}),
	})
	if len(entries) != 1 {
		t.Fatalf("uppercase header entries=%+v", entries)
	}
	none := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/a", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: false}}),
	})
	if len(none) != 0 {
		t.Fatalf("absent header flagged: %+v", none)
	}
	// Case-insensitive body key, nested in array.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a", 200, `[{"Deprecated":true}]`),
	})
	if len(entries) != 1 {
		t.Fatalf("body marker entries=%+v", entries)
	}
	// Marker in request body only is not response evidence.
	reqOnly := ex("alice", "POST", "https://api.example.test/v1/a", 200, "{}")
	reqOnly.RequestBody = `{"deprecated":true}`
	if got := Analyze([]models.Exchange{reqOnly}); len(got) != 0 {
		t.Fatalf("request marker flagged: %+v", got)
	}
	// Malformed / trailing-data bodies carry no evidence.
	for _, body := range []string{`{"deprecated":true`, `{"deprecated":true} {}`, ``, `null`, `42`} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/a", 200, body),
		}); len(got) != 0 {
			t.Errorf("body %q flagged: %+v", body, got)
		}
	}
}

func TestHardeningTemplateAndValueHygiene(t *testing.T) {
	canary := "canary" + "secretvalue123"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://user:"+canary+"@api.example.test/v1/wallets/wallet-abcdef-123?token="+canary+"#"+canary, 200,
			`{"deprecated":true,"note":"`+canary+`"}`),
		ex("alice", "GET", "https://api.example.test/v2/wallets/a1b2c3d4e5", 200, "{}"),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	rendered := fmt.Sprintf("%+v %s", entries[0], entries[0].Detail())
	if strings.Contains(rendered, canary) || strings.Contains(rendered, "wallet-abcdef-123") ||
		strings.Contains(rendered, "a1b2c3d4e5") {
		t.Fatalf("value leaked: %s", rendered)
	}
	if entries[0].Template != "/wallets/{id}" {
		t.Fatalf("template=%q", entries[0].Template)
	}
}

func TestHardeningHostShapes(t *testing.T) {
	// Uppercase hosts group; marker labels anywhere in
	// subdomain; near-miss labels quiet.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://API.EXAMPLE.TEST/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://STAGING.API.EXAMPLE.TEST/v2/widgets", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Fatalf("uppercase hosts entries=%+v", entries)
	}
	for _, host := range []string{"stagingx.api.example.test", "xstaging.api.example.test",
		"contest.api.example.test", "developer.api.example.test"} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
			ex("alice", "GET", "https://"+host+"/v2/widgets", 200, "{}"),
		})
		// development is a marker; developer is not.
		if len(got) != 0 {
			t.Errorf("host %s flagged: %+v", host, got)
		}
	}
	// Non-prod alone (no prod host) is not sprawl.
	only := Analyze([]models.Exchange{
		ex("alice", "GET", "https://staging.api.example.test/v2/widgets", 200, "{}"),
	})
	if len(only) != 0 {
		t.Fatalf("nonprod alone flagged: %+v", only)
	}
	// IP hosts never non-prod.
	ips := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://127.0.0.1/v2/widgets", 200, "{}"),
	})
	if len(ips) != 0 {
		t.Fatalf("IP host flagged: %+v", ips)
	}
}

func TestHardeningDeterministicImmutableEmpty(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	input := []models.Exchange{
		ex("bob", "get", "https://staging.api.example.test/v1/things/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things/2", 200, "{}"),
		ex("alice", "POST", "https://api.example.test/v1/things/3", 201, "{}"),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated")
	}
	if len(first) != 1 || first[0].Hits != 3 {
		t.Fatalf("entries=%+v", first)
	}
	// Method case groups, identities/statuses sorted.
	if !reflect.DeepEqual(first[0].Methods, []string{"GET", "POST"}) ||
		!reflect.DeepEqual(first[0].Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(first[0].Statuses, []int{200, 201}) {
		t.Fatalf("aggregation wrong: %+v", first[0])
	}
}

func TestHardeningLowTrafficBoundary(t *testing.T) {
	build := func(total int) []Entry {
		exchanges := make([]models.Exchange, 0, total)
		for i := 0; i < total-1; i++ {
			exchanges = append(exchanges, ex("alice", "GET", "https://api.example.test/v2/users/1", 200, "{}"))
		}
		exchanges = append(exchanges, exHeaders("alice", "GET", "https://api.example.test/v1/dead", 200,
			[]models.HeaderRecord{{Name: "Sunset", Present: true}}))
		return Analyze(exchanges)
	}
	if got := build(49); len(got) != 1 || got[0].LowTraffic {
		t.Fatalf("49 exchanges = %+v, want not low-traffic", got)
	}
	if got := build(50); len(got) != 1 || !got[0].LowTraffic {
		t.Fatalf("50 exchanges = %+v, want low-traffic", got)
	}
}

func TestHardeningVersionSegmentShapes(t *testing.T) {
	// Percent-encoded and uppercase version segments.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/%76%31/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/V2/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Oldest != "v1" || entries[0].Newest != "v2" {
		t.Fatalf("encoded version entries=%+v", entries)
	}
	// Near-miss segments are route words, not versions.
	for _, seg := range []string{"version2", "v2beta", "beta2", "legacy-api", "v", "v2."} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/"+seg+"/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(got) != 0 {
			t.Errorf("segment %s treated as version: %+v", seg, got)
		}
	}
}
