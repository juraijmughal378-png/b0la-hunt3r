package sensitivefile

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AK second pass (2026-12-28b): variation selectors are
// invisible default-ignorable marks (U+FE00–U+FE0F and the
// U+E0100 supplement), and long s (ſ) case-folds to s, so
// neither may disguise a sensitive file. Shareable templates
// and near-miss names stay quiet, and disguised/plain
// spellings pool as one endpoint.
func TestReview20261228bVariationSelectorsAndLongS(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/.e\ufe0fnv", KindDotEnv},
		{"/.e\ufe00nv", KindDotEnv},
		{"/.e\U000e0100nv", KindDotEnv},
		{"/credential\u017f", KindCredentials},
		{"/\u017fecrets.yaml", KindCredentials},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Verdict != VerdictServed {
			t.Errorf("%q: %+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{
		"/.e\ufe0fnv.example",
		"/credential\u017f-guide",
		"/\u017fecrets-guide.yaml",
		"/environment",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %q: %+v, want none", path, got)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/.env", 403),
		ex("bob", "GET", "https://lab.test/.e\ufe0fnv", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].Verdict != VerdictServed {
		t.Errorf("pooling: %+v, want one 2-hit served entry", entries)
	}
}

// An Authorization scheme plus its value riding in a path
// segment (Bearer <value>, Basic <value>) is credential
// material and must never print; the bare scheme word as a
// route segment carries no value and survives.
func TestReview20261228bAuthSchemeSegmentLeak(t *testing.T) {
	fake := "SHORT" + "FAKE" + "VALUE"
	for _, seg := range []string{"Bearer%20" + fake, "Basic%20" + fake} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/"+seg+"/.env", 200)})
		if len(entries) != 1 {
			t.Fatalf("%q: %+v, want one entry", seg, entries)
		}
		if blob := entries[0].Endpoint + "|" + entries[0].Detail(); strings.Contains(blob, fake) {
			t.Errorf("auth segment leaked: %s", blob)
		}
	}
	// Hand-built Detail must scrub it too.
	e := Entry{Method: "GET", Endpoint: "https://lab.test/Bearer " + fake + "/.env",
		Verdict: VerdictServed, Kind: KindDotEnv, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); strings.Contains(d, fake) {
		t.Errorf("hand-built detail leaked: %s", d)
	}
	entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/bearer/.env", 200)})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "/bearer/.env") {
		t.Errorf("control: %+v, want /bearer/.env preserved", entries)
	}
}

// Archive-wrapped backup/dump names and common SQL-dump and
// credential/config file names are sensitive files even
// though the archive suffix or the exact dump name differs
// from backup.sql/dump.sql. Generic archives, schema files,
// plain /backup and shareable templates stay ordinary.
func TestReview20261228bBackupArchiveAndNamedFiles(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/backup.zip", KindBackup},
		{"/backup.tar.gz", KindBackup},
		{"/dump.tar.gz", KindBackup},
		{"/db.sql", KindSQLDump},
		{"/database.sql", KindSQLDump},
		{"/mysqldump.sql", KindSQLDump},
		{"/.htaccess", KindWebConfig},
		{"/.aws/config", KindAWSCredentials},
		{"/credentials.yaml", KindCredentials},
		{"/secrets.json", KindCredentials},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Verdict != VerdictServed {
			t.Errorf("%s: %+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{
		"/site.zip", "/archive.tar.gz", "/schema.sql", "/backup",
		"/backup.txt", "/dump", "/backup.example.zip",
		"/.htaccess.example", "/aws/config", "/config.yaml",
		"/secrets.example.json",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %s: %+v, want none", path, got)
		}
	}
}
