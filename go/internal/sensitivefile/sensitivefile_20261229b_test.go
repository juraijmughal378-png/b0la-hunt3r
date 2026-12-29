package sensitivefile

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (vocabulary): credential stores
// outside the named list evade the inventory — a KeePass
// database (.kdbx), a Kerberos keytab (.keytab), a Vault
// token file (.vault-token) and a GCP service-account key
// (service-account.json) are the same disclosure class as
// the .pem/.jks shapes already inventoried.
func TestSensitivefile20261229bCredentialStores(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/vault.kdbx", KindCredentials},
		{"/etc/krb5.keytab", KindPrivateKey},
		{"/.vault-token", KindCredentials},
		{"/service-account.json", KindCredentials},
		{"/prod/service_account.json", KindCredentials},
		{"/vault.kdbx.bak", KindCredentials},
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
	// Benign controls: shareable templates and lookalike
	// ordinary files stay quiet.
	for _, path := range []string{
		"/vault.kdbx.example",
		"/service-account.json.example",
		"/keytab-guide.html",
		"/my-service-account.json.txt",
		"/vault-token-rotation.html",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %s: entries=%+v, want none", path, got)
		}
	}
}
