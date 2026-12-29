package webrtcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a credential getter spelled with a quoted
// or computed key (get 'credential'(){...},
// get ['credential'](){...}) is the same RTCIceServer
// credential member as the bare get credential(){...}
// form and invokes the same way when the dictionary is
// read, so returning a secret from it must stay loud.
// Only the exact key counts: a credentialx/other getter
// is a different member, and a credential getter with
// no return (or an empty return) overrides an earlier
// credential entry with an empty value, last wins.
func TestWebRTCGuard20261229QuotedCredentialGetter(t *testing.T) {
	// Bypass spellings: loud credentials.
	for _, entry := range []string{
		`get 'credential'(){return 's3cr3tvalue'}`,
		`get "credential"(){return 's3cr3tvalue'}`,
		"get `credential`(){return 's3cr3tvalue'}",
		`get ['credential'](){return 's3cr3tvalue'}`,
		`get ['cred'+'ential'](){return 's3cr3tvalue'}`,
		`credential:'',get 'credential'(){return 's3cr3tvalue'}`,
		// Positive controls: already-loud spellings.
		`get credential(){return 's3cr3tvalue'}`,
		`credential:'s3cr3tvalue'`,
	} {
		body := `const c={urls:'turn:relay.example.test:3478',` + entry + `};`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if e, ok := verdicts(entries)[VerdictTURNCredentials]; !ok || !e.Loud {
			t.Errorf("%s want loud credentials: %+v", entry, entries)
		}
	}
	// Quiet controls: a different member, or a credential
	// getter whose effective value is empty.
	for _, entry := range []string{
		`get 'credential'(){return ''}`,
		`get 'other'(){return 's3cr3tvalue'}`,
		`get credentialx(){return 's3cr3tvalue'}`,
		`credential:'s3cr3tvalue',get 'credential'(){}`,
		`credential:'s3cr3tvalue',get credential(){}`,
	} {
		body := `const c={urls:'turn:relay.example.test:3478',` + entry + `};`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		by := verdicts(entries)
		if _, loud := by[VerdictTURNCredentials]; loud {
			t.Errorf("%s flagged loud: %+v", entry, entries)
		}
		if e, ok := by[VerdictTURNServer]; !ok || e.Loud {
			t.Errorf("%s want quiet TURN server: %+v", entry, entries)
		}
	}
}
