package frameguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-26 adversarial review: disguised labels,
// secret/ID leakage, count inflation. Cross-origin
// pooling was already pinned 2026-12-25 and re-checked
// here as a positive control.
func TestReview20261226(t *testing.T) {
	frame := `<iframe src="https://widget.test/x"></iframe>`
	ex := func(id, method, url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, URL: url,
			Status: 200, ResponseBody: body}
	}
	// Positive control: homograph page hosts stay separate
	// and the genuine unsandboxed signal fires for each.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/dash", frame),
		ex("bob", "GET", "https://\u0430.test/dash", frame)})
	if len(entries) != 2 {
		t.Fatalf("homograph page hosts pooled: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictCrossOriginUnsandboxed || len(e.Identities) != 1 {
			t.Errorf("genuine signal lost/pooled: %+v", e)
		}
	}
	// Modifier-letter identity twin is alice; a comma
	// cannot forge a second identity.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/dash", frame),
		ex("\u1d2c\u02e1\u1d35\u1d9c\u1d31", "GET", "https://a.test/dash", frame)})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Errorf("modifier twin split identity: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice, bob", "GET", "https://a.test/dash", frame)})
	if len(entries) != 1 || strings.Contains(entries[0].Identities[0], ",") {
		t.Errorf("comma label forges identity list: %+v", entries)
	}
	// No-dot email and provider-secret labels never print.
	for _, secret := range []string{"alice@intranet", "whsec_abcdefghij", "npm_abcdefghij"} {
		entries := Analyze([]models.Exchange{
			ex(secret, "GET", "https://a.test/dash", frame)})
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
			strings.Contains(entries[0].Detail(), "abcdefghij") ||
			strings.Contains(entries[0].Detail(), "alice@intranet") {
			t.Errorf("secret/email label %q leaked: %+v", secret, entries)
		}
	}
	// Spaced method padding aggregates with GET (pinned
	// 2026-12-19 padding semantics, positive control).
	entries = Analyze([]models.Exchange{
		ex("alice", " g e t ", "https://a.test/dash", frame),
		ex("bob", "GET", "https://a.test/dash", frame)})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Errorf("spaced method padding split: %+v", entries)
	}
	// Framed-host leakage: provider-secret and
	// credential-prefixed host labels redact; an ordinary
	// host label survives.
	for host, leak := range map[string]string{
		"whsec_abcdefghij.test":       "abcdefghij",
		"password-hunter2secret.test": "hunter2secret",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://a.test/dash",
			`<iframe src="https://`+host+`/x"></iframe>`)})
		if len(entries) != 1 || strings.Contains(strings.Join(entries[0].Hosts, ","), leak) ||
			strings.Contains(entries[0].Detail(), leak) {
			t.Errorf("framed host %q leaked %q: %+v", host, leak, entries)
		}
	}
	entries = Analyze([]models.Exchange{ex("alice", "GET", "https://a.test/dash",
		`<iframe src="https://password-reset.test/x"></iframe>`)})
	if len(entries) != 1 || !strings.Contains(strings.Join(entries[0].Hosts, ","), "password-reset") {
		t.Errorf("ordinary host label redacted: %+v", entries)
	}
	// Template ID/secret leakage: prefixed, signed and
	// extension IDs fold like cspguard; no-dot email and
	// credential-prefixed segments never print.
	for seg, leak := range map[string]string{
		"usr_41": "41", "42.json": "42", "-42": "42",
		"doc-9": "doc-9", "alice@intranet": "alice@intranet",
		"token-abcdefghij": "abcdefghij",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://a.test/users/"+seg, frame)})
		if len(entries) != 1 || strings.Contains(entries[0].Template, leak) {
			t.Errorf("segment %q leaked %q: %+v", seg, leak, entries)
		}
	}
	// Count controls: two real iframes are two hits (not
	// inflation), and a unicode-hyphen sandbox token is
	// not a browser token, so the frame stays sandboxed.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/dash", frame+frame)})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Errorf("two real frames miscounted: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex("alice", "GET", "https://a.test/dash",
		"<iframe src=\"https://widget.test/x\" sandbox=\"allow\u2010scripts allow\u2010same\u2010origin\"></iframe>")})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxed {
		t.Errorf("unicode-hyphen sandbox token posed as escape combo: %+v", entries)
	}
}
