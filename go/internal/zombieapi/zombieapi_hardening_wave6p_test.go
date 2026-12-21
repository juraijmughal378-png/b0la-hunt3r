package zombieapi

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6P: identifier-shaped identities and
// methods, comma forging, short negative IDs, compound
// credential segment names, version-in-host sprawl, host
// spelling, and hand-built Detail honesty.

func TestWave6PIdentityAndMethodValuesNeverPrinted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exHeaders("alice@example.com", "GET", "https://api.example.test/v1/things", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		exHeaders("Ab3dEf6hIjKlMnOpQrStUvWx", "SECRETTOKEN123456789", "https://api.example.test/v1/things", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("alice,bob", "GET,POST", "https://api.example.test/v1/things", 200, `{"deprecated":true}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	// Two identifier-shaped labels redact (and de-duplicate);
	// the comma label cannot forge a second identity.
	if !reflect.DeepEqual(e.Identities, []string{"alice bob", "{redacted}"}) {
		t.Fatalf("identities=%q", e.Identities)
	}
	rendered := e.Template + e.Detail() + strings.Join(e.Methods, ",")
	for _, leaked := range []string{"alice@example.com", "Ab3dEf6h", "SECRETTOKEN123456789", "alice,bob"} {
		if strings.Contains(rendered, leaked) {
			t.Errorf("%q leaked into %q", leaked, rendered)
		}
	}
}

func TestWave6PNegativeIDAndCompoundCredentialSegments(t *testing.T) {
	for _, seg := range []string{
		"-101", "client_secret=abc", "auth_token=abc",
		"jwt=abc", "signing_key=abc", "session_token=abc",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/things/"+seg, 200, `{"deprecated":true}`),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: entries=%+v", seg, entries)
		}
		if strings.Contains(entries[0].Template, "abc") ||
			strings.Contains(entries[0].Template, "-101") {
			t.Errorf("%s leaked into template %q", seg, entries[0].Template)
		}
	}
}

func TestWave6PVersionInHostSprawl(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://v1.example.test/things", 200, "{}"),
		ex("alice", "GET", "https://v2.example.test/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1" || entries[0].Newest != "v2" {
		t.Fatalf("host-version entries=%+v", entries)
	}
	// Same host version twice fabricates nothing, and a
	// version-shaped registrable domain is not a variant.
	none := Analyze([]models.Exchange{
		ex("alice", "GET", "https://v2.example.test/things", 200, "{}"),
		ex("alice", "GET", "https://v02.example.test/things", 200, "{}"),
		ex("alice", "GET", "https://v1.example.co.uk/things", 200, "{}"),
		ex("alice", "GET", "https://v2.example.co.uk/things", 200, "{}"),
	})
	// v1/v2 under example.co.uk ARE subdomain variants;
	// only the v2/v02 pair must stay quiet, so exactly
	// one entry (the co.uk family) is expected.
	if len(none) != 1 || none[0].Oldest != "v1" {
		t.Fatalf("canonical host-version entries=%+v", none)
	}
	// Path version wins over a host label.
	mixed := Analyze([]models.Exchange{
		ex("alice", "GET", "https://v9.example.test/v1/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
	})
	if len(mixed) != 1 || mixed[0].Oldest != "v1" || mixed[0].Newest != "v2" {
		t.Fatalf("path-over-host entries=%+v", mixed)
	}
}

func TestWave6PHostSpellingGroups(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://staging..example.test../v1/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost ||
		entries[0].NonProdHost != "staging.example.test" {
		t.Fatalf("host-spelling entries=%+v", entries)
	}
}

func TestWave6PDetailHandBuiltHonesty(t *testing.T) {
	unknown := Entry{Template: "/x"}.Detail()
	if strings.Contains(unknown, "non-production host") ||
		!strings.Contains(unknown, "no zombie verdict") ||
		!strings.Contains(unknown, "statuses none") {
		t.Fatalf("unknown-verdict detail=%q", unknown)
	}
	deprecated := Entry{Template: "/x", Verdict: VerdictDeprecatedServed}.Detail()
	if !strings.Contains(deprecated, "statuses none") {
		t.Fatalf("empty-status detail=%q", deprecated)
	}
}
