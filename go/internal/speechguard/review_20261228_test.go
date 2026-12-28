package speechguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: secret/email/ID-shaped identity
// labels, methods and template segments printed raw
// (a whsec_ label and method, usr_41 and an email
// segment in the template), and a hand-built Detail
// echoed secrets, duplicates, a negative hit count,
// an implausible status and claimed Web Speech use
// for an unknown verdict.
func TestReview28SecretLeakAndDetail(t *testing.T) {
	body := `<script>new SpeechRecognition()</script>`
	got := Analyze([]models.Exchange{{
		IdentityLabel: "whsec_abc123xyz", Method: "whsec_abc123xyz",
		Status: 200, ResponseBody: body,
		URL: "https://app.example.test/usr_41/alice@localhost/whsec_abc123xyz",
	}})
	if len(got) != 1 {
		t.Fatalf("entries: %+v", got)
	}
	joined := got[0].Template + " " + got[0].Method + " " +
		strings.Join(got[0].Identities, ",") + " " + got[0].Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice@localhost"} {
		if strings.Contains(joined, leak) {
			t.Errorf("leak %q in %q", leak, joined)
		}
	}
	// Hand-built Detail hygiene.
	e := Entry{Template: "/x/whsec_abc123xyz", Method: "whsec_abc123xyz",
		Verdict: "bogus_verdict", Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123xyz"},
		Statuses:   []int{200, 200, 99999, -1},
		Shapes:     []string{"SpeechRecognition", "SpeechRecognition", "whsec_abc123xyz"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "-3", "99999", "uses Web Speech"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "200") != 1 ||
		strings.Count(d, "SpeechRecognition") != 1 {
		t.Errorf("detail duplicates: %s", d)
	}
	if !strings.Contains(d, "signal only") {
		t.Errorf("detail lost signal-only framing: %s", d)
	}
	// Positive controls: ordinary identity/method stay
	// readable and quiet on https; http stays loud.
	got = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	if len(got) != 1 || got[0].Loud || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Errorf("quiet control: %+v", got)
	}
	got = Analyze([]models.Exchange{ex("http://app.example.test/x", body)})
	if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
}
