package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold method/path/param spellings
// evaded judgement, punycode vs unicode host split one
// origin (fabricating credential_cross_host), secret/comma
// identity labels printed, ID-suffix segments printed, and
// a hand-built entry claimed an unsafe write for an
// unknown verdict with a secret subject verbatim.

func reviewEntries(ex []models.Exchange, allowed []string) map[string][]Entry {
	out := map[string][]Entry{}
	for _, e := range Analyze(ex, allowed) {
		out[e.Verdict] = append(out[e.Verdict], e)
	}
	return out
}

func TestReviewMathSpellingsJudge(t *testing.T) {
	ex := []models.Exchange{
		{Method: "𝐏𝐎𝐒𝐓", URL: "https://api.test/𝐝elete/42", Status: 200, IdentityLabel: "alice"},
		{Method: "GET", URL: "https://api.test/x?𝐭oken=supersecretvalue", Status: 200, IdentityLabel: "alice"},
		{Method: "POST", URL: "https://api.test/delete/42", Status: 200, IdentityLabel: "alice"},
	}
	got := reviewEntries(ex, []string{"api.test"})
	if len(got[VerdictDestructiveWrite]) == 0 {
		t.Errorf("math-bold POST /𝐝elete not destructive: %v", got)
	}
	if len(got[VerdictSecretInURL]) == 0 {
		t.Errorf("math-bold 𝐭oken param not secret_in_url: %v", got)
	}
}

func TestReviewPunycodeHostOneOrigin(t *testing.T) {
	ex := []models.Exchange{
		{Method: "GET", URL: "https://xn--nxasmq6b.example/x?token=supersecretvalue", Status: 200, IdentityLabel: "alice"},
		{Method: "GET", URL: "https://β.example/x?token=supersecretvalue", Status: 200, IdentityLabel: "alice"},
		// Homograph host stays a distinct origin.
		{Method: "GET", URL: "https://api.test/x?token=supersecretvalue", Status: 200, IdentityLabel: "alice"},
		{Method: "GET", URL: "https://аpi.test/x?token=supersecretvalue", Status: 200, IdentityLabel: "alice"},
	}
	got := reviewEntries(ex, nil)
	for _, e := range got[VerdictCredentialCrossHost] {
		joined := strings.Join(e.Hosts, ",")
		if strings.Contains(joined, "xn--") && strings.Contains(joined, "β") {
			t.Errorf("punycode/unicode split fabricated cross-host: %+v", e)
		}
	}
	found := false
	for _, e := range got[VerdictCredentialCrossHost] {
		if len(e.Hosts) >= 2 {
			found = true
		}
	}
	if !found {
		t.Errorf("genuine cross-host secret lost: %v", got)
	}
}

func TestReviewSecretLabelAndTemplate(t *testing.T) {
	ex := []models.Exchange{
		{Method: "POST", URL: "https://api.test/usr_41/delete", Status: 200, IdentityLabel: "whsec_abc123def456"},
		{Method: "POST", URL: "https://api.test/usr_41/delete", Status: 200, IdentityLabel: "alice,bob"},
		{Method: "POST", URL: "https://api.test/usr_41/delete", Status: 200, IdentityLabel: "𝐚𝐥𝐢𝐜𝐞"},
		{Method: "POST", URL: "https://api.test/usr_41/delete", Status: 200, IdentityLabel: "alice"},
	}
	for _, e := range Analyze(ex, []string{"api.test"}) {
		blob := e.Subject + strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"whsec_", "alice,bob", "usr_41", "𝐚𝐥𝐢𝐜𝐞"} {
			if strings.Contains(blob, leak) {
				t.Errorf("leak %q in %+v", leak, e)
			}
		}
		if e.Verdict == VerdictDestructiveWrite {
			alice := 0
			for _, id := range e.Identities {
				if id == "alice" {
					alice++
				}
			}
			if alice != 1 {
				t.Errorf("math twin split identity: %+v", e)
			}
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Verdict: "bogus", Subject: "whsec_abc123def456", Hosts: []string{"whsec_abc123def456"}}.Detail()
	if strings.Contains(d, "whsec_") || strings.Contains(d, "no idempotency") {
		t.Errorf("hand-built Detail claims/leaks: %s", d)
	}
	// Positive control: genuine entry renders its claim.
	d = Entry{Verdict: VerdictUnsafeWrite, Subject: "POST /orders"}.Detail()
	if !strings.Contains(d, "no idempotency") {
		t.Errorf("genuine Detail lost: %s", d)
	}
}
