package sensitivefile

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Correct behaviour only:
// a failure here is a bug report, not a pinned quirk.

func TestHardeningSensitiveSpellingsDetected(t *testing.T) {
	cases := []struct{ path, kind string }{
		{"/.ENV", KindDotEnv},
		{"/.Env.Production", KindDotEnv},
		{"/%2eenv", KindDotEnv},
		{"/.%65nv", KindDotEnv},
		{"/.env/", KindDotEnv},
		{"/.env//", KindDotEnv},
		{"//.env", KindDotEnv},
		{"/app//.env", KindDotEnv},
		// Matrix parameters ride along on Java stacks; the
		// file is still .env and the session value must not
		// be recorded.
		{"/.env;jsessionid=abc123session", KindDotEnv},
		// Windows/IIS trailing dot and space spellings.
		{"/.env.", KindDotEnv},
		{"/.env%20", KindDotEnv},
		{"/.env%09", KindDotEnv},
		// NTFS alternate data stream spelling.
		{"/.env::$DATA", KindDotEnv},
		{"/config.php::$DATA", KindPHPConfig},
		// Null-byte truncation spellings.
		{"/.env%00", KindDotEnv},
		{"/.env%00.png", KindDotEnv},
		// Dot segments name the same file after the
		// server normalises the path.
		{"/./.env", KindDotEnv},
		{"/app/../.env", KindDotEnv},
		{"/app/%2e%2e/.env", KindDotEnv},
		{"/app/..%2f.env", KindDotEnv},
		{"/%2e/.env", KindDotEnv},
		{"/a/b/../../.env", KindDotEnv},
		{"/../.env", KindDotEnv},
		// Backslash separators (Windows/IIS, WHATWG).
		{"/\\.env", KindDotEnv},
		{"/app\\..\\.env", KindDotEnv},
		{"/.git\\config", KindGit},
		{"/.git%5cconfig", KindGit},
		{"/.GIT/CONFIG", KindGit},
		{"/.git/./config", KindGit},
		{"/x/../.git/HEAD", KindGit},
		{"/.git/%2e%2e/.git/config", KindGit},
		{"/.AWS/Credentials", KindAWSCredentials},
		{"/.aws%2fcredentials", KindAWSCredentials},
		{"/CONFIG.PHP.BAK", KindPHPConfig},
		{"/backup.SQL.GZ", KindSQLDump},
		{"/dump.sql.zip", KindSQLDump},
		{"/id_rsa.bak", KindPrivateKey},
		{"/private.key.old", KindPrivateKey},
		{"/composer.lock.bak", KindLockfile},
		{"/.DS_STORE", KindDSStore},
		{"/WEB.CONFIG", KindWebConfig},
		{"/AppSettings.Production.JSON", KindAppSettings},
		{"/appsettings.Production.json.bak", KindAppSettings},
		{"/.env.local.bak", KindDotEnv},
		{"/x.bak/", KindBackup},
		// Double suffixes keep the named kind.
		{"/config.php.bak.gz", KindPHPConfig},
		{"/backup.sql.gz.bak", KindSQLDump},
		{"/id_rsa.old.gz", KindPrivateKey},
		// Common sensitive names in the same families.
		{"/id_ed25519", KindPrivateKey},
		{"/id_ecdsa", KindPrivateKey},
		{"/.envrc", KindDotEnv},
		{"/.htpasswd", KindCredentials},
		{"/docker-compose.override.yml", KindDockerCompose},
		{"/compose.override.yaml", KindDockerCompose},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+tc.path, 200),
		})
		if len(entries) != 1 {
			t.Errorf("%s: want 1 entry, got %d: %+v", tc.path, len(entries), entries)
			continue
		}
		if entries[0].Kind != tc.kind {
			t.Errorf("%s: kind = %s, want %s", tc.path, entries[0].Kind, tc.kind)
		}
		if strings.Contains(entries[0].Endpoint, "abc123session") {
			t.Errorf("%s: session value leaked in endpoint %q", tc.path, entries[0].Endpoint)
		}
	}
}

func TestHardeningLookalikesIgnored(t *testing.T) {
	paths := []string{
		"/.environment",
		"/.env-foo",
		"/my.env.txt",
		"/.git/config.json",
		"/.git/HEAD.txt",
		"/.env.example",
		"/.ENV.EXAMPLE",
		"/.env.example.bak",
		"/.env.sample.gz",
		// Shareable templates stay shareable under stacked
		// backup/archive suffixes.
		"/.env.example.bak.gz",
		"/.env.template.zip.bak",
		"/.env.sample.old.zip",
		"/id_rsa.pub",
		"/ID_RSA.PUB.BAK",
		"/id_rsa.pub.bak.gz",
		"/wp-config-sample.php.old",
		"/wp-config-sample.php.bak.gz",
		"/download/.env/extra",
		"/search?q=/.env",
		// Double-encoded names decode once on the server
		// to a literal %2eenv file, not to .env.
		"/%252eenv",
		"/%252egit%252fconfig",
		"/appsettings..json",
		"/appsettings.json.txt",
		"/web.config.txt",
		"/.ds_store.txt",
		"/.bak",
		"/.old",
		"/.swp",
		"/credentials-guide",
		"/config.json",
	}
	for _, path := range paths {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+path, 200),
		})
		if len(entries) != 0 {
			t.Errorf("%s: want no entries, got %+v", path, entries)
		}
	}
	for _, raw := range []string{
		"ftp://app.example.test/.env",
		"ws://app.example.test/.env",
		"wss://app.example.test/.env",
		"//app.example.test/.env",
		"https:/// .env",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)}); len(entries) != 0 {
			t.Errorf("%q: want no entries, got %+v", raw, entries)
		}
	}
}

func TestHardeningIdentityAndMethodNormalising(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test/.env", 403),
		ex("", "GET", "https://app.example.test/.env", 403),
		ex("   ", "GET", "https://app.example.test/.env", 403),
		ex("bob\nFAKE-LOUD-LINE", "GET\r\nX-Injected: 1", "https://app.example.test/.env", 403),
		ex("carol", "GET /other", "https://app.example.test/.env", 403),
	})
	if len(entries) != 1 {
		t.Fatalf("want 1 grouped entry, got %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 6 {
		t.Fatalf("entry = %+v, want method GET hits 6", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob", "carol"}) {
		t.Fatalf("identities = %v, want trimmed [alice bob carol], no empty", e.Identities)
	}
	if strings.Contains(e.Detail(), "FAKE-LOUD-LINE") || strings.Contains(e.Detail(), "X-Injected") ||
		strings.Contains(e.Detail(), "\n") {
		t.Fatalf("detail carries injected identity/method text: %q", e.Detail())
	}
	// A blank method is a malformed recording, not an
	// inventory row with an empty method.
	if entries := Analyze([]models.Exchange{
		ex("alice", "", "https://app.example.test/.env", 200),
		ex("alice", "   ", "https://app.example.test/.env", 200),
	}); len(entries) != 0 {
		t.Fatalf("blank-method exchanges must be skipped, got %+v", entries)
	}
}

func TestHardeningHostAndTemplateGrouping(t *testing.T) {
	// Host spellings of one endpoint group together:
	// case, trailing dot, default port.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://APP.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test./.env", 403),
		ex("alice", "GET", "https://app.example.test:443/.env", 403),
	}))
	if e.Hits != 3 || e.Endpoint != "https://app.example.test/.env" {
		t.Fatalf("host spellings must group: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://app.example.test:80/.env", 200),
		ex("alice", "GET", "http://app.example.test/.env", 403),
	}))
	if e.Hits != 2 || e.Endpoint != "http://app.example.test/.env" {
		t.Fatalf("default http port must group: %+v", e)
	}
	// A non-default port is a different endpoint.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test:8443/.env", 200),
		ex("alice", "GET", "https://app.example.test/.env", 200),
	}); len(entries) != 2 {
		t.Fatalf("non-default port must stay separate: %+v", entries)
	}
	// Dot-segment spellings group with the plain path.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test/app/../.env", 403),
		ex("alice", "GET", "https://app.example.test/./.env", 403),
		ex("alice", "GET", "https://app.example.test/%2e/.env", 403),
	}))
	if e.Hits != 4 || e.Endpoint != "https://app.example.test/.env" {
		t.Fatalf("dot-segment spellings must group: %+v", e)
	}
	// Matrix parameters on a parent segment are stripped.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/app;jsessionid=sessionvalue123/.env", 200),
		ex("alice", "GET", "https://app.example.test/app/.env", 403),
	}))
	if e.Hits != 2 || e.Endpoint != "https://app.example.test/app/.env" {
		t.Fatalf("matrix parent must group without the value: %+v", e)
	}
}

func TestHardeningIDSegmentsFolded(t *testing.T) {
	groups := [][]string{
		{"/users/cust_42/.env", "/users/cust_99/.env"},
		{"/users/abc123/.env", "/users/xyz789/.env"},
		{"/users/-1234/.env", "/users/-9876/.env"},
		// 23-hex and 24-hex (ObjectId) segments are IDs.
		{"/507f1f77bcf86cd79943901/.env", "/507f1f77bcf86cd79943902/.env"},
		{"/507f1f77bcf86cd799439011/.env", "/507f1f77bcf86cd799439012/.env"},
		{"/users/42.json/.env", "/users/99.json/.env"},
	}
	for _, pair := range groups {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+pair[0], 200),
			ex("alice", "GET", "https://app.example.test"+pair[1], 403),
		})
		if len(entries) != 1 {
			t.Errorf("%v: want 1 grouped entry, got %+v", pair, entries)
			continue
		}
		if !strings.Contains(entries[0].Endpoint, "{id}") && !strings.Contains(entries[0].Endpoint, "{redacted}") {
			t.Errorf("%v: endpoint %q must fold the ID segment to {id}", pair, entries[0].Endpoint)
		}
		for _, p := range pair {
			parts := strings.Split(p, "/")
			seg := parts[len(parts)-2]
			if strings.Contains(entries[0].Endpoint, seg) || strings.Contains(entries[0].Detail(), seg) {
				t.Errorf("%v: ID value %q leaked in %+v", pair, seg, entries[0])
			}
		}
	}
}

func TestHardeningNoValueLeakage(t *testing.T) {
	const secret = "never-print-me-98765"
	token := "0123456789abcdef0123456789abcdef"
	entries := Analyze([]models.Exchange{
		{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://alice:" + secret + "@app.example.test/app;jsessionid=" + secret + "/.env?token=" + secret + "#" + secret,
			RequestBody:  secret,
			ResponseBody: "DB_PASSWORD=" + secret,
		},
		ex("alice", "GET", "https://app.example.test/reset="+token+"/.env", 200),
		ex("alice", "GET", "https://app.example.test/users/alice@example.test/.env", 200),
		// A token riding in the sensitive file name itself
		// (.env.<token>) is still a value, not structure.
		ex("alice", "GET", "https://app.example.test/.env."+token, 200),
		ex("alice", "GET", "https://app.example.test/appsettings."+token+".json", 200),
	})
	if len(entries) == 0 {
		t.Fatal("want entries")
	}
	for _, e := range entries {
		if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Detail(), secret) ||
			strings.Contains(e.Endpoint, token) || strings.Contains(e.Detail(), token) ||
			strings.Contains(e.Endpoint, "alice@example.test") {
			t.Errorf("value leaked in %+v / %q", e, e.Detail())
		}
	}
}

func TestHardeningVerdictBoundaries(t *testing.T) {
	for _, tc := range []struct {
		statuses []int
		verdict  string
	}{
		{[]int{199}, VerdictInconclusive},
		{[]int{300}, VerdictInconclusive},
		{[]int{-1}, VerdictInconclusive},
		{[]int{999}, VerdictInconclusive},
		{[]int{401, 403, 404}, VerdictInconclusive},
		{[]int{403, 301}, VerdictInconclusive},
		{[]int{204, 401}, VerdictServed},
	} {
		var exchanges []models.Exchange
		for _, status := range tc.statuses {
			exchanges = append(exchanges, ex("alice", "GET", "https://app.example.test/.env", status))
		}
		if e := only(t, Analyze(exchanges)); e.Verdict != tc.verdict {
			t.Errorf("statuses %v verdict = %s, want %s", tc.statuses, e.Verdict, tc.verdict)
		}
	}
	// A hand-built entry with an unknown verdict must not
	// borrow the inconclusive wording as if it were judged.
	d := Entry{Method: "GET", Endpoint: "https://app.example.test/.env", Kind: KindDotEnv, Verdict: "bogus"}.Detail()
	if !strings.Contains(strings.ToLower(d), "unknown") {
		t.Errorf("unknown-verdict detail must say so: %q", d)
	}
	_ = Entry{}.Detail() // must not panic
}

func TestHardeningDeterminismAndImmutability(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "HEAD", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test/composer.lock", 200),
		ex("alice", "GET", "https://app.example.test/.env", 403),
		ex("bob", "GET", "https://other.example.test/id_rsa", 404),
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("carol", "GET", "https://app.example.test/web.config", 403),
	}
	snapshot := append([]models.Exchange(nil), input...)
	first := Analyze(input)
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated: %+v", input)
	}
	reversed := make([]models.Exchange, 0, len(input))
	for i := len(input) - 1; i >= 0; i-- {
		reversed = append(reversed, input[i])
	}
	if second := Analyze(reversed); !reflect.DeepEqual(first, second) {
		t.Fatalf("order-dependent output:\nfirst  %+v\nsecond %+v", first, second)
	}
	// Mutating a returned entry must not poison later calls.
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mutated"
		first[0].Statuses[0] = -999
	}
	third := Analyze(input)
	for _, e := range third {
		for _, id := range e.Identities {
			if id == "mutated" {
				t.Fatalf("returned slice aliases internal state: %+v", third)
			}
		}
		for _, s := range e.Statuses {
			if s == -999 {
				t.Fatalf("returned statuses alias internal state: %+v", third)
			}
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated by later calls: %+v", input)
	}
}
