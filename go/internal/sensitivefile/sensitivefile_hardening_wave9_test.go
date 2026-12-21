package sensitivefile

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave9 (2026-12-20): hand-built Detail
// sanitisation, secret-shaped identity labels, fullwidth
// methods, trailing-dot/ADS spellings, backup/archive
// suffixes, more named files, host-label and port
// canonicalisation, scheme-without-slashes URLs.

func TestWave9HandBuiltDetailSanitised(t *testing.T) {
	const secret = "never-print-me-98765"
	d := Entry{
		Method:     "GET\nFAKE-LINE",
		Endpoint:   "https://user:" + secret + "@app.example.test/users/42/.env?token=" + secret + "#frag",
		Kind:       "dotenv\nFAKE",
		Verdict:    VerdictServed,
		Identities: []string{"alice\nFAKE-LINE", "alice@example.test"},
		Hits:       1,
		Statuses:   []int{200},
	}.Detail()
	for _, bad := range []string{secret, "FAKE", "\n", "alice@example.test", "?token="} {
		if strings.Contains(d, bad) {
			t.Errorf("detail %q contains %q", d, bad)
		}
	}
	if !strings.Contains(d, "https://app.example.test/users/{id}/.env") {
		t.Errorf("detail %q must keep the sanitised endpoint template", d)
	}
}

func TestWave9IdentityAndMethodFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("sk-live-abcdefgh12345678", "GET", "https://app.example.test/.env", 200),
		ex("alice@example.test", "GET", "https://app.example.test/.env", 403),
		ex("ａｌｉｃｅ", "ＧＥＴ", "https://app.example.test/.env", 403),
		ex(strings.Repeat("a", 200), strings.Repeat("G", 200), "https://app.example.test/.env", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want GET group plus capped-method group", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "sk-live") || strings.Contains(e.Detail(), "alice@example.test") {
			t.Errorf("secret-shaped identity leaked: %+v / %q", e, e.Detail())
		}
		if len(e.Method) > 32 {
			t.Errorf("method not capped: %q", e.Method)
		}
		for _, id := range e.Identities {
			if len([]rune(id)) > 65 {
				t.Errorf("identity not capped: %q", id)
			}
		}
	}
	// Fullwidth method/label fold onto the plain spelling.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("ａｌｉｃｅ", "ＧＥＴ", "https://app.example.test/.env", 403),
	}))
	if e.Hits != 2 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("fullwidth spelling must group: %+v", e)
	}
}

func TestWave9SensitiveSpellingsDetected(t *testing.T) {
	cases := []struct{ path, kind string }{
		{"/config.php.", KindPHPConfig},
		{"/id_rsa.", KindPrivateKey},
		{"/.git/config.", KindGit},
		{"/.env:stream", KindDotEnv},
		{"/config.php:stream", KindPHPConfig},
		{"/backup.sql.tar.gz", KindSQLDump},
		{"/backup.sql.tgz", KindSQLDump},
		{"/config.php~", KindPHPConfig},
		{"/.env~", KindDotEnv},
		{"/foo.php.orig", KindBackup},
		{"/foo.php.swo", KindBackup},
		{"/foo.php.backup", KindBackup},
		{"/.git-credentials", KindCredentials},
		{"/.netrc", KindCredentials},
		{"/terraform.tfstate", KindCredentials},
		{"/terraform.tfstate.backup", KindCredentials},
		{"/server.key", KindPrivateKey},
		{"/private.pem", KindPrivateKey},
		{"/cert.p12", KindPrivateKey},
		{"/bun.lockb", KindLockfile},
		{"/uv.lock", KindLockfile},
		{"/docker-compose.prod.yml", KindDockerCompose},
		{"/compose.staging.yaml", KindDockerCompose},
		{"/.git/index", KindGit},
		{"/.git/logs/HEAD", KindGit},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+tc.path, 200),
		})
		if len(entries) != 1 || entries[0].Kind != tc.kind {
			t.Errorf("%s: entries = %+v, want one %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{
		"/public.key", "/public.pem", "/docker-compose.example.yml",
		"/.env.example.txt", "/compose.yml.txt",
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+path, 200),
		}); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", path, entries)
		}
	}
}

func TestWave9HostPortAndSchemeSpellings(t *testing.T) {
	// Leading-zero default port groups with the plain host.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test:0443/.env", 403),
	}))
	if e.Hits != 2 || e.Endpoint != "https://app.example.test/.env" {
		t.Fatalf("leading-zero default port must group: %+v", e)
	}
	// Scheme without slashes and leading C0 controls still
	// resolve to the host in a browser.
	for _, raw := range []string{
		"https:app.example.test/.env",
		"https:/app.example.test/.env",
		"\x01https://app.example.test/.env",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)}); len(entries) != 1 {
			t.Errorf("%q: entries = %+v, want one", raw, entries)
		}
	}
	// A token riding in a subdomain label never prints.
	const label = "a1b2c3d4e5f6a1b2"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://"+label+".example.test/.env", 200),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint, label) ||
		strings.Contains(entries[0].Detail(), label) {
		t.Fatalf("subdomain token leaked: %+v", entries)
	}
	// name=value parent segment folds.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/token=letterssecret/.env", 200),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint, "letterssecret") {
		t.Fatalf("name=value segment leaked: %+v", entries)
	}
}
