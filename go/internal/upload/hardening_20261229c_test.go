package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass 2026-12-29 (encoding): the ideographic
// full stop U+3002 is a dot spelling normalising
// servers fold like the fullwidth full stop U+FF0E
// already handled, so shell。php names the same
// executable as shell.php. A name whose only dot is
// ideographic and whose suffix is benign stays benign.
func TestHardening20261229cIdeographicDot(t *testing.T) {
	for _, name := range []string{"shell。php", "dir/shell。phtml", "shell。PHP"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Errorf("%q verdict = %s, want executable", name, e.Verdict)
		}
	}
	for _, name := range []string{"photo。png", "notes。txt"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict == VerdictExecutableUploadServed {
			t.Errorf("control %q verdict = %s", name, e.Verdict)
		}
	}
}
