package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave33ex(url string, status int) models.Exchange {
	return models.Exchange{Method: "GET", URL: url, Status: status}
}

// Glued and semver version spellings are the same sprawl
// as /v1 vs /v2: api-v1, apiv1, version1, ver-1 and
// v1.2.3 must pair with their replacement, while a
// resource-glued orders-v1 must not merge families.
func TestWave33GluedAndSemverVersions(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://api.example.test/api-v1/orders", "https://api.example.test/api-v2/orders"},
		{"https://api.example.test/apiv1/orders", "https://api.example.test/v2/orders"},
		{"https://api.example.test/version1/orders", "https://api.example.test/version2/orders"},
		{"https://api.example.test/ver-1/orders", "https://api.example.test/ver_2/orders"},
		{"https://api.example.test/v1.0.0/orders", "https://api.example.test/v2.0.0/orders"},
		{"https://api-v1.example.test/orders", "https://api-v2.example.test/orders"},
	} {
		entries := Analyze([]models.Exchange{wave33ex(pair[0], 200), wave33ex(pair[1], 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
			entries[0].Oldest != "v1" || entries[0].Newest != "v2" {
			t.Errorf("%s vs %s = %+v, want one old-version v1->v2", pair[0], pair[1], entries)
		}
	}
	// Patch ordering: v1.2.3 is older than v1.2.10, and
	// v1.0.1 is newer than v1 (not the same variant).
	entries := Analyze([]models.Exchange{
		wave33ex("https://api.example.test/v1.2.10/orders", 200),
		wave33ex("https://api.example.test/v1.2.3/orders", 200),
	})
	if len(entries) != 1 || entries[0].Oldest != "v1.2.3" || entries[0].Newest != "v1.2.10" {
		t.Errorf("patch order = %+v", entries)
	}
	// Resource-glued names keep their resource: no merge.
	entries = Analyze([]models.Exchange{
		wave33ex("https://api.example.test/orders-v1/list", 200),
		wave33ex("https://api.example.test/users-v2/list", 200),
	})
	if len(entries) != 0 {
		t.Errorf("resource-glued merge fabricated %+v", entries)
	}
	// A word merely starting with a prefix is no version.
	if _, ok := canonicalVariant("verify1"); ok {
		t.Error("verify1 claimed as version")
	}
	if _, ok := canonicalVariant("version"); ok {
		t.Error("bare version claimed as version")
	}
}

// Tenant-per-subdomain platforms and ccSLD registries:
// unrelated tenants must not assemble one verdict.
func TestWave33TenantGroupingNoFabrication(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://alice.blogspot.com/v1/orders", "https://bob.blogspot.com/v2/orders"},
		{"https://alice.pages.dev/v1/orders", "https://bob.pages.dev/v2/orders"},
		{"https://api.example.ne.jp/v1/orders", "https://api.other.ne.jp/v2/orders"},
		{"https://api.example.or.jp/v1/orders", "https://api.other.or.jp/v2/orders"},
	} {
		if entries := Analyze([]models.Exchange{wave33ex(pair[0], 200), wave33ex(pair[1], 200)}); len(entries) != 0 {
			t.Errorf("%s vs %s fabricated %+v", pair[0], pair[1], entries)
		}
	}
	// Same tenant, staging subdomain: still sprawl.
	entries := Analyze([]models.Exchange{
		wave33ex("https://staging.alice.blogspot.com/orders", 200),
		wave33ex("https://alice.blogspot.com/orders", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Errorf("same-tenant staging = %+v", entries)
	}
}

// Numbered non-prod instances count; letter-suffixed
// words (devops) do not.
func TestWave33NumberedNonProdHosts(t *testing.T) {
	for _, host := range []string{"staging2", "dev2", "qa1", "test3", "beta2"} {
		entries := Analyze([]models.Exchange{
			wave33ex("https://"+host+".example.test/orders", 200),
			wave33ex("https://api.example.test/orders", 200),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
			t.Errorf("%s = %+v, want nonprod verdict", host, entries)
		}
	}
	for _, host := range []string{"devops", "testing", "stagecoach", "democracy"} {
		entries := Analyze([]models.Exchange{
			wave33ex("https://"+host+".example.test/orders", 200),
			wave33ex("https://api.example.test/orders", 200),
		})
		if len(entries) != 0 {
			t.Errorf("%s fabricated %+v", host, entries)
		}
	}
}

// The deprecated marker as string/number, and only those.
func TestWave33DeprecatedMarkerShapes(t *testing.T) {
	for body, want := range map[string]bool{
		`{"deprecated":true}`: true, `{"deprecated":"true"}`: true,
		`{"deprecated":" TRUE "}`: true, `{"deprecated":1}`: true,
		`{"deprecated":false}`: false, `{"deprecated":"false"}`: false,
		`{"deprecated":0}`: false, `{"deprecated":2}`: false,
		`{"deprecated":"yes"}`: false, `{"deprecated":null}`: false,
	} {
		ex := wave33ex("https://api.example.test/orders", 200)
		ex.ResponseBody = body
		got := len(Analyze([]models.Exchange{ex})) == 1
		if got != want {
			t.Errorf("body %s verdict=%v, want %v", body, got, want)
		}
	}
}

// Composed vs decomposed identity labels are one
// identity in the listing, not two.
func TestWave33IdentityComposition(t *testing.T) {
	a := wave33ex("https://api.example.test/v1/orders", 200)
	a.IdentityLabel = "caf\u00e9"
	b := wave33ex("https://api.example.test/v2/orders", 200)
	b.IdentityLabel = "cafe\u0301"
	entries := Analyze([]models.Exchange{a, b})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Fatalf("composed/decomposed = %+v, want one identity", entries)
	}
	if strings.Count(entries[0].Detail(), "caf") != 1 {
		t.Errorf("detail lists identity twice: %s", entries[0].Detail())
	}
}
