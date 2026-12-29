package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second pass 2026-12-29: .user.ini is the PHP
// per-directory config file (the .htaccess/web.config
// class): served into a web root it reconfigures PHP
// for that directory. A plain .ini upload is not.
func TestHardening20261229bUserIni(t *testing.T) {
	for _, name := range []string{".user.ini", ".USER.INI", "dir/.user.ini"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Errorf("%q verdict = %s, want executable", name, e.Verdict)
		}
	}
	for _, name := range []string{"settings.ini", "user.ini", "my.user.ini.txt"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict == VerdictExecutableUploadServed {
			t.Errorf("control %q verdict = %s", name, e.Verdict)
		}
	}
}
