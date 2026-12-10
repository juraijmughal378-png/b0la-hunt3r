package sensitivefile

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestEachKindGroup(t *testing.T) {
	cases := []struct{ path, kind string }{
		// dotenv
		{"/.env", KindDotEnv},
		{"/app/.env.local", KindDotEnv},
		{"/.env.production", KindDotEnv},
		// git
		{"/.git/config", KindGit},
		{"/repo/.git/HEAD", KindGit},
		// sql_dump
		{"/backup.sql", KindSQLDump},
		{"/db/dump.sql", KindSQLDump},
		{"/backup.sql.gz", KindSQLDump},
		// backup
		{"/index.php.bak", KindBackup},
		{"/settings.old", KindBackup},
		{"/.index.php.swp", KindBackup},
		// php_config
		{"/wp-config.php", KindPHPConfig},
		{"/includes/config.php", KindPHPConfig},
		{"/config.php.bak", KindPHPConfig}, // named kind beats backup suffix
		// credentials
		{"/credentials", KindCredentials},
		{"/private/credentials.json", KindCredentials},
		// private_key
		{"/private.key", KindPrivateKey},
		{"/.ssh/id_rsa", KindPrivateKey},
		// aws_credentials
		{"/.aws/credentials", KindAWSCredentials},
		{"/home/app/.aws/credentials", KindAWSCredentials},
		// docker_compose
		{"/docker-compose.yml", KindDockerCompose},
		{"/docker-compose.yaml", KindDockerCompose},
		{"/compose.yml", KindDockerCompose},
		// lockfile (lower sensitivity)
		{"/composer.lock", KindLockfile},
		{"/package-lock.json", KindLockfile},
		{"/yarn.lock", KindLockfile},
		// ds_store
		{"/.DS_Store", KindDSStore},
		{"/images/.DS_Store", KindDSStore},
		// web_config
		{"/web.config", KindWebConfig},
		// appsettings
		{"/appsettings.json", KindAppSettings},
		{"/appsettings.Production.json", KindAppSettings},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+tc.path, 200),
		}))
		if e.Kind != tc.kind {
			t.Fatalf("%s kind = %s, want %s", tc.path, e.Kind, tc.kind)
		}
		if e.Verdict != VerdictServed || e.Method != "GET" || e.Hits != 1 {
			t.Fatalf("%s entry = %+v", tc.path, e)
		}
		if e.Endpoint != "https://app.example.test"+tc.path {
			t.Fatalf("%s endpoint = %s", tc.path, e.Endpoint)
		}
		seen[tc.kind] = true
	}
	for _, kind := range []string{
		KindDotEnv, KindGit, KindSQLDump, KindBackup, KindPHPConfig,
		KindCredentials, KindPrivateKey, KindAWSCredentials,
		KindDockerCompose, KindLockfile, KindDSStore, KindWebConfig,
		KindAppSettings,
	} {
		if !seen[kind] {
			t.Fatalf("kind %s not exercised", kind)
		}
	}
}

func TestVerdicts(t *testing.T) {
	for _, tc := range []struct {
		statuses []int
		verdict  string
	}{
		{[]int{200}, VerdictServed},
		{[]int{201}, VerdictServed},
		{[]int{204}, VerdictServed},
		{[]int{299}, VerdictServed},
		{[]int{200, 403}, VerdictServed}, // a serve outranks a refusal
		{[]int{401}, VerdictRefused},
		{[]int{403}, VerdictRefused},
		{[]int{401, 403}, VerdictRefused},
		{[]int{404}, VerdictInconclusive},
		{[]int{302}, VerdictInconclusive},
		{[]int{500}, VerdictInconclusive},
		{[]int{0}, VerdictInconclusive},
		{[]int{403, 404}, VerdictInconclusive}, // not only refusals
	} {
		var exchanges []models.Exchange
		for _, status := range tc.statuses {
			exchanges = append(exchanges,
				ex("alice", "GET", "https://app.example.test/.env", status))
		}
		e := only(t, Analyze(exchanges))
		if e.Verdict != tc.verdict {
			t.Fatalf("statuses %v verdict = %s, want %s", tc.statuses, e.Verdict, tc.verdict)
		}
		if e.Hits != len(tc.statuses) {
			t.Fatalf("statuses %v hits = %d", tc.statuses, e.Hits)
		}
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "get", "https://APP.example.test/users/42/.env?x=1", 403),
		ex("alice", "GET", "https://app.example.test/users/7/.env", 200),
		ex("alice", "GET", "https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/.env/", 403),
		ex("bob", "GET", "https://app.example.test/users/42/%2Eenv#frag", 200),
	}))
	if e.Endpoint != "https://app.example.test/users/{id}/.env" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if e.Method != "GET" || e.Kind != KindDotEnv || e.Hits != 4 ||
		e.Verdict != VerdictServed {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestGroupingSeparatesMethodAndEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "HEAD", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test/admin/.env", 200),
		ex("alice", "GET", "https://other.example.test/.env", 200),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEncodedGitPath(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.git%2Fconfig", 200),
	}))
	if e.Kind != KindGit || e.Endpoint != "https://app.example.test/.git/config" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestNormalFilesIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/index.html", 200),
		ex("alice", "GET", "https://app.example.test/app.js", 200),
		ex("alice", "GET", "https://app.example.test/style.css", 200),
		ex("alice", "GET", "https://app.example.test/logo.png", 200),
		ex("alice", "GET", "https://app.example.test/package.json", 200),
		ex("alice", "GET", "https://app.example.test/composer.json", 200),
		ex("alice", "GET", "https://app.example.test/config.json", 200),
		ex("alice", "GET", "https://app.example.test/settings.json", 200),
		ex("alice", "GET", "https://app.example.test/README.md", 200),
		ex("alice", "GET", "https://app.example.test/.gitignore", 200),
		ex("alice", "GET", "https://app.example.test/.env.example", 200),
		ex("alice", "GET", "https://app.example.test/.env.sample", 200),
		ex("alice", "GET", "https://app.example.test/id_rsa.pub", 200),
		ex("alice", "GET", "https://app.example.test/wp-config-sample.php", 200),
		ex("alice", "GET", "https://app.example.test/environment", 200),
		ex("alice", "GET", "https://app.example.test/credentials-guide", 200),
		ex("alice", "GET", "https://app.example.test/backup", 200),
		ex("alice", "GET", "https://app.example.test/file.bakery", 200),
		ex("alice", "GET", "https://app.example.test/file.old.html", 200),
		ex("alice", "GET", "https://app.example.test/.git/objects/ab/cdef", 200),
		ex("alice", "GET", "https://app.example.test/.env/config", 200),
		ex("alice", "GET", "https://app.example.test/download?file=.env", 200),
		ex("alice", "GET", "ftp://app.example.test/.env", 200),
		ex("alice", "GET", "/.env", 200),
		ex("alice", "GET", "://not a url", 200),
		ex("alice", "GET", "", 0),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSortOrderLockfileLower(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/web.config", 403),    // refused
		ex("alice", "GET", "https://app.example.test/.DS_Store", 404),     // inconclusive
		ex("alice", "GET", "https://app.example.test/composer.lock", 200), // served, lower kind
		ex("alice", "GET", "https://app.example.test/.env", 200),          // served
	})
	want := []struct{ verdict, kind string }{
		{VerdictServed, KindDotEnv},
		{VerdictServed, KindLockfile},
		{VerdictInconclusive, KindDSStore},
		{VerdictRefused, KindWebConfig},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Kind != w.kind {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Kind, w.verdict, w.kind)
		}
	}
}

func TestDetailValueFreeNeverBody(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://alice:" + secret + "@app.example.test/.env?token=" + secret,
			RequestBody:  secret,
			ResponseBody: "DB_PASSWORD=" + secret,
		},
		ex("alice", "GET", "https://app.example.test/composer.lock", 200),
		ex("alice", "GET", "https://app.example.test/id_rsa", 404),
		ex("alice", "GET", "https://app.example.test/.aws/credentials", 403),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if !strings.Contains(e.Detail(), e.Kind) {
			t.Fatalf("detail should name the kind: %s", e.Detail())
		}
	}
	for _, verdict := range []string{VerdictServed, VerdictInconclusive, VerdictRefused} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
	// The lockfile detail states its lower sensitivity.
	for _, e := range entries {
		if e.Kind == KindLockfile && !strings.Contains(e.Detail(), "lower sensitivity") {
			t.Fatalf("lockfile detail = %s", e.Detail())
		}
	}
}
