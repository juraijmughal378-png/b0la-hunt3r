package sensitivefile

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave38 (2026-12-20), reviewer second pass over
// wave9: Windows trailing dot/space stripping, lookalike
// and double-encoded sensitive names, more named files and
// backup spellings, route-word segments, secret-shaped
// methods, host canonicalisation, deterministic kind
// ordering and hand-built Detail canonicalisation.

func TestWave38SensitiveSpellingsDetected(t *testing.T) {
	cases := []struct{ path, kind string }{
		{"/.env. .", KindDotEnv},
		{"/config.php . .", KindPHPConfig},
		{"/wp-config.php.save", KindPHPConfig},
		{"/config.php.bak2", KindPHPConfig},
		{"/foo.php.bak2", KindBackup},
		{"/foo.php.tmp", KindBackup},
		{"/%23config.php%23", KindPHPConfig},
		{"/.%23config.php", KindPHPConfig},
		{"/.svn/entries", KindGit},
		{"/.hg/hgrc", KindGit},
		{"/.docker/config.json", KindCredentials},
		{"/.kube/config", KindCredentials},
		{"/database.yml", KindCredentials},
		{"/secrets.yaml", KindCredentials},
		{"/.credentials", KindCredentials},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+tc.path, 200),
		})
		if len(entries) != 1 || entries[0].Kind != tc.kind {
			t.Errorf("%s: entries = %+v, want one %s", tc.path, entries, tc.kind)
		}
	}
	// Shareable templates stay quiet under the new spellings.
	for _, path := range []string{"/%23.env.example%23", "/.env.example.save", "/database.example.yml"} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+path, 200),
		}); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", path, entries)
		}
	}
}

func TestWave38LookalikeNamesGroupWithPlain(t *testing.T) {
	zwsp := string(rune(0x200b))
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test/.e"+zwsp+"nv", 403),
	}))
	if e.Hits != 2 || e.Endpoint != "https://app.example.test/.env" {
		t.Fatalf("lookalike spellings must group: %+v", e)
	}
	// A genuine non-Latin route segment keeps its spelling.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/caf%C3%A9/.env", 200),
	})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "caf") {
		t.Fatalf("unicode route segment mangled: %+v", entries)
	}
}

func TestWave38RouteWordsAndHostCanonicalisation(t *testing.T) {
	for _, seg := range []string{"oauth2", "html5", "v2", "api2026"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/"+seg+"/.env", 200),
		}))
		if e.Endpoint != "https://app.example.test/"+seg+"/.env" {
			t.Errorf("route word %s folded: %q", seg, e.Endpoint)
		}
	}
	// ID-shaped segments still fold.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/abc123/.env", 200),
	}))
	if e.Endpoint != "https://app.example.test/{id}/.env" {
		t.Errorf("id segment not folded: %q", e.Endpoint)
	}
	// Trailing-dot host spellings group with the plain host.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test../.env", 403),
	}))
	if e.Hits != 2 || e.Endpoint != "https://app.example.test/.env" {
		t.Fatalf("trailing-dot host must group: %+v", e)
	}
}

func TestWave38SecretMethodNeverPrints(t *testing.T) {
	const secret = "sk-live-abcdefgh12345678"
	entries := Analyze([]models.Exchange{
		ex("alice", secret, "https://app.example.test/.env", 200),
	})
	if len(entries) != 1 || entries[0].Method != "{redacted}" {
		t.Fatalf("secret method: entries = %+v, want one redacted method", entries)
	}
	if strings.Contains(strings.ToLower(entries[0].Detail()), secret) {
		t.Errorf("secret method leaked in detail %q", entries[0].Detail())
	}
	// Ordinary custom methods survive.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "PROPFIND", "https://app.example.test/.env", 200),
	}))
	if e.Method != "PROPFIND" {
		t.Errorf("custom method folded: %q", e.Method)
	}
}

func TestWave38DeterministicKindOrder(t *testing.T) {
	// Both long final segments redact to one endpoint; the
	// kind tiebreak must make the order stable.
	exchanges := []models.Exchange{
		ex("alice", "GET", "https://app.example.test/appsettings."+strings.Repeat("a", 80)+".json", 200),
		ex("alice", "GET", "https://app.example.test/"+strings.Repeat("b", 80)+".key", 200),
	}
	first := Analyze(exchanges)
	if len(first) != 2 || first[0].Kind != KindAppSettings || first[1].Kind != KindPrivateKey {
		t.Fatalf("kind order = %+v, want appsettings before private_key", first)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
}

func TestWave38HandBuiltDetailCanonical(t *testing.T) {
	statuses := []int{500, 200, 200, 403}
	d := Entry{Method: "GET", Endpoint: "https://app.example.test/.env", Kind: KindDotEnv,
		Verdict: VerdictServed, Identities: []string{"alice"}, Hits: -3,
		Statuses: statuses}.Detail()
	if !strings.Contains(d, "0 hit(s)") || !strings.Contains(d, "statuses 200, 403, 500") {
		t.Errorf("detail %q must clamp hits and canonicalise statuses", d)
	}
	if !reflect.DeepEqual(statuses, []int{500, 200, 200, 403}) {
		t.Errorf("Detail mutated its Statuses slice: %v", statuses)
	}
}
