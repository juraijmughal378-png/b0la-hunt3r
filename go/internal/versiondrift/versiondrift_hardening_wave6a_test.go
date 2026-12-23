package versiondrift

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6A (glued and semver versions): real APIs ship
// api-v1 / apiv1 / version1 / ver-1 and v1.2.3 spellings
// (the zombieapi rule). A drift inventory that only reads
// bare vN[.N] splits those families by template and sees
// no variants at all — the asymmetry is invisible.
func TestWave6AGluedAndSemverVersions(t *testing.T) {
	for name, pair := range map[string][2]string{
		"api-v":   {"http://lab/api-v1/users/4", "http://lab/api-v2/users/4"},
		"apiv":    {"http://lab/apiv1/users/4", "http://lab/apiv2/users/4"},
		"version": {"http://lab/version1/users/4", "http://lab/version2/users/4"},
		"ver-":    {"http://lab/ver-1/users/4", "http://lab/ver-2/users/4"},
		"semver":  {"http://lab/v1.2.3/users/4", "http://lab/v2.0.0/users/4"},
		"mixed":   {"http://lab/v1/users/4", "http://lab/api-v2/users/4"},
	} {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200),
			ex("alice", "GET", pair[1], 403),
		}))
		if f.Template != "/users/{id}" || f.Verdict != VerdictAsymmetry || len(f.Variants) != 2 {
			t.Errorf("%s: family = %+v, want /users/{id} asymmetry", name, f)
			continue
		}
		for _, v := range f.Variants {
			if !strings.HasPrefix(v.Name, "v") || strings.Contains(v.Name, "api") ||
				strings.Contains(v.Name, "version") || strings.Contains(v.Name, "ver-") {
				t.Errorf("%s: variant name %q is not the canonical version", name, v.Name)
			}
		}
	}
	// Glued and bare spellings of one version are one
	// variant, not drift: api-v2 beside v2 is a single
	// variant family and stays unreported.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api-v2/users/4", 200),
		ex("alice", "GET", "http://lab/v2/users/4", 403),
		ex("alice", "GET", "http://lab/v2.0.0/users/4", 200),
	})
	if len(families) != 0 {
		t.Fatalf("one version in three spellings reported as drift: %+v", families)
	}
	// A resource word that merely starts like a version
	// prefix keeps its name: orders-v1 is not a variant.
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders-v1/list", 200),
		ex("alice", "GET", "http://lab/orders-v2/list", 403),
	})
	if len(families) != 0 {
		t.Fatalf("resource-glued segments fabricated drift: %+v", families)
	}
}

// Wave 6A (value hygiene): negative IDs collapse like
// positive ones, a sensitive name=value segment keeps
// only its name however short the value (zombieapi rule),
// an email-shaped identity is an identifier not a name,
// and a comma cannot forge a second identity or glue two
// methods into a fabricated one.
func TestWave6AValueHygiene(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice@example.test", "GET,POST", "http://lab/v1/users/-42/token=abc", 200),
		ex("alice,bob", "GET", "http://lab/v2/users/-99/token=xyz", 403),
	}))
	if f.Template != "/users/{id}/token={redacted}" {
		t.Fatalf("template = %s, want negative ID collapsed and token value redacted", f.Template)
	}
	for _, v := range f.Variants {
		for _, id := range v.Identities {
			if strings.Contains(id, "@") || strings.Contains(id, ",") {
				t.Errorf("identity %q leaks or forges", id)
			}
		}
		for _, m := range v.Methods {
			if m != "GET" {
				t.Errorf("method %q, want GET (comma must not glue POST)", m)
			}
		}
	}
	if strings.Contains(f.Detail(), "abc") && strings.Contains(f.Detail(), "token=abc") {
		t.Fatalf("detail leaks token value: %s", f.Detail())
	}
}
