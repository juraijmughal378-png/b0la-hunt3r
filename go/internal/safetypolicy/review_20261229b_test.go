package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass, vocabulary: passcode and
// the security/confirmation/sms/email/authenticator code
// names were not sensitive names, so such a code in a URL
// was not secret_in_url and the same code sent to a second
// host was not credential-cross-host (report/sarif treat
// passcode as a labelled secret since 2026-12-29).
func TestReview29bCodeNamesSensitive(t *testing.T) {
	fake := strings.Join([]string{"fake", "code", "value", "29"}, "-")
	for _, name := range []string{
		"passcode", "security_code", "confirmation_code",
		"sms_code", "email_code", "authenticator_code",
	} {
		out := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.test/items?"+name+"="+fake, 200, ""),
		}, []string{"api.test"})
		if len(verdicts(out)[VerdictSecretInURL]) != 1 {
			t.Errorf("%s in URL not flagged: %+v", name, out)
		}
		for _, e := range out {
			if strings.Contains(e.Subject+e.Detail(), fake) {
				t.Errorf("%s value leaked: %+v", name, e)
			}
		}
	}
	// The same passcode on a second host is cross-host too.
	out := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/verify", 200, `{"passcode":"`+fake+`"}`),
		ex("alice", "POST", "https://other.test/verify", 200, `{"passcode":"`+fake+`"}`),
	}, []string{"api.test", "other.test"})
	if len(verdicts(out)[VerdictCredentialCrossHost]) != 1 {
		t.Errorf("passcode cross-host missed: %+v", out)
	}
	// Positive controls: a benign parameter stays quiet and
	// the plain token spelling still flags.
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?view=full", 200, ""),
	}, []string{"api.test"})
	if len(out) != 0 {
		t.Errorf("benign parameter flagged: %+v", out)
	}
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?token="+fake, 200, ""),
	}, []string{"api.test"})
	if len(verdicts(out)[VerdictSecretInURL]) != 1 {
		t.Errorf("token positive control: %+v", out)
	}
}
