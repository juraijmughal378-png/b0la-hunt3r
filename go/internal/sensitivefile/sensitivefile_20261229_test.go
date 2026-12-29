package sensitivefile

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Credential-bearing files outside the named list evade
// the inventory entirely: a PuTTY private key (.ppk), a
// Java keystore (.jks), Terraform variable files
// (.tfvars, which routinely hold cloud secrets) and a
// served SQLite database (.sqlite/.sqlite3) are the same
// disclosure class as the .pem/.p12 and dump.sql shapes
// already inventoried.
func TestLaneLKeystoreTfvarsAndSQLiteFiles(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/deploy.ppk", KindPrivateKey},
		{"/keystore.jks", KindPrivateKey},
		{"/prod.tfvars", KindCredentials},
		{"/prod.tfvars.json", KindCredentials},
		{"/app.sqlite", KindSQLDump},
		{"/data/db.sqlite3", KindSQLDump},
		{"/prod.tfvars.bak", KindCredentials},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Verdict != VerdictServed {
			t.Errorf("%s: entries=%+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	// Positive control: a named file already covered still flags.
	entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/.env", 200)})
	if len(entries) != 1 || entries[0].Kind != KindDotEnv {
		t.Errorf("control: entries=%+v, want dotenv", entries)
	}
	// Benign controls: shareable templates and ordinary
	// files with similar names stay quiet.
	for _, path := range []string{
		"/terraform.tfvars.example",
		"/database.sqlite.example",
		"/notes.txt",
		"/tfvars-guide.html",
		"/sqlite-tutorial.html",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %s: entries=%+v, want none", path, got)
		}
	}
}
