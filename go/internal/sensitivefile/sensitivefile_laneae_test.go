package sensitivefile

// Lane AE (2026-12-23): a control/invalid byte glued to
// the file name (.env%01evil, config.php%ff) dodged the
// inventory while debugpath truncates the same spelling
// to the plain segment; and short provider-prefixed keys
// printed verbatim as a parent segment, a file name
// (sk-liveSHORT.key) and a subdomain label.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneAEControlTruncatedFileName(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/.env%01evil", KindDotEnv},
		{"/config.php%ff", KindPHPConfig},
		{"/.git%01evil/config", KindGit},
		{"/.aws%01/credentials", KindAWSCredentials},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+tc.path, 200),
		})
		if len(entries) != 1 || entries[0].Kind != tc.kind {
			t.Errorf("%s entries = %+v, want one %s", tc.path, entries, tc.kind)
		}
		if len(entries) == 1 && strings.ContainsAny(entries[0].Endpoint, "\x01\xff") {
			t.Errorf("%s endpoint leaked control bytes: %q", tc.path, entries[0].Endpoint)
		}
	}
	// A leading control byte names no file, and shareable
	// templates stay quiet even control-truncated.
	for _, p := range []string{"/%01.env", "/.env.example%01evil", "/id_rsa.pub", "/.env.example"} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test"+p, 200),
		}); len(entries) != 0 {
			t.Errorf("%s inventoried: %+v", p, entries)
		}
	}
}

func TestLaneAESecretSegmentsAndHostRedacted(t *testing.T) {
	for _, u := range []string{
		"https://app.example.test/sk-liveSHORT/.env",
		"https://app.example.test/ghp_SHORTSECRET/.env",
		"https://app.example.test/sk-liveSHORT.key",
		"https://sk-liveSHORT.example.test/.env",
		"https://ghp_SHORTSECRET.example.test/.env",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(entries) != 1 {
			t.Errorf("%s entries = %+v, want one", u, entries)
			continue
		}
		for _, bad := range []string{"SHORT", "sk-live", "ghp_"} {
			if strings.Contains(entries[0].Endpoint+entries[0].Detail(), bad) {
				t.Errorf("%s leaked %q in %q", u, bad, entries[0].Endpoint)
			}
		}
		if !strings.Contains(entries[0].Endpoint, "{redacted}") {
			t.Errorf("%s endpoint = %q, want a {redacted} part", u, entries[0].Endpoint)
		}
	}
	// Colon/"=" credential-assignment identity labels
	// redact; lookalike route words stay structure.
	entries := Analyze([]models.Exchange{
		ex("password:hunter2", "GET", "https://app.example.test/risk-management/.env", 200),
	})
	if len(entries) != 1 || entries[0].Endpoint != "https://app.example.test/risk-management/.env" {
		t.Fatalf("entries = %+v, want risk-management kept", entries)
	}
	if len(entries[0].Identities) != 1 ||
		!strings.HasPrefix(entries[0].Identities[0], "{redacted}~") {
		t.Errorf("identities = %v, want one {redacted}~hash", entries[0].Identities)
	}
}
