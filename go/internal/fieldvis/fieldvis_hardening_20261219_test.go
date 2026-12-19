package fieldvis

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening wave: sensitive-name gaps synced
// with the exposure module's same-day additions,
// homoglyph gaps, secret leakage through method /
// identity / glued field keys, and fullwidth/format
// aggregation splits.

func TestH19SensitiveNameGaps(t *testing.T) {
	body := `{"totp":"x","mnemonic":"x","seedPhrase":"x",` +
		`"accessKey":"x","to` + "к" + `en":"x","p` + "і" + `n":"x",` +
		`"pa` + "ѕѕ" + `word":"x","authority":"x","access":"x",` +
		`"seedCount":1,"mnemonicHint":"x"}`
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/profile", 200, body),
	}))
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("verdict = %s, want sensitive", tmpl.Verdict)
	}
	for _, want := range []string{
		"totp", "mnemonic", "seedPhrase", "accessKey",
		"to" + "к" + "en", "p" + "і" + "n", "pa" + "ѕѕ" + "word",
	} {
		found := false
		for _, got := range tmpl.SensitiveFields {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("sensitive fields %v missing %q", tmpl.SensitiveFields, want)
		}
	}
	for _, quiet := range []string{"authority", "access", "seedCount"} {
		for _, got := range tmpl.SensitiveFields {
			if got == quiet {
				t.Errorf("lookalike %q flagged sensitive", quiet)
			}
		}
	}
}

func TestH19MethodAndIdentitySecretsNeverPrinted(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "Bearer FAKECREDVALUE123456", "http://lab/api/a", 200, `{"id":1}`),
		ex("ghp_FAKECREDVALUE1234567890", "GET", "http://lab/api/b", 200, `{"id":1,"password":"x"}`),
		ex("alice sk-live-FAKECREDVALUE1234", "GET", "http://lab/api/c", 200, `{"id":1,"name":"n"}`),
		ex("bob", "GET", "http://lab/api/c", 200, `{"id":2}`),
	})
	blob := ""
	for _, tmpl := range templates {
		blob += tmpl.Method + "|" + tmpl.Template + "|" +
			strings.Join(tmpl.Identities, ",") + "|" + tmpl.Detail() + "\n"
		for id, fields := range tmpl.FieldsByID {
			blob += id + ":" + strings.Join(fields, ",") + "\n"
		}
	}
	for _, secret := range []string{
		"FAKECREDVALUE123456", "ghp_FAKECREDVALUE1234567890",
		"sk-live-FAKECREDVALUE1234",
	} {
		if strings.Contains(blob, secret) {
			t.Errorf("secret %q leaked into inventory:\n%s", secret, blob)
		}
	}
}

func TestH19GluedSecretFieldKeysNeverPrinted(t *testing.T) {
	body := `{"password=FAKESECRETVALUE1":"x",` +
		`"token: FAKESECRETVALUE2":"x",` +
		`"alice sk-live-FAKESECRETVALUE3":"x","id":1}`
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/profile", 200, body),
	}))
	blob := strings.Join(tmpl.SensitiveFields, ",") + "|" + tmpl.Detail()
	for _, fields := range tmpl.FieldsByID {
		blob += "|" + strings.Join(fields, ",")
	}
	for _, secret := range []string{
		"FAKESECRETVALUE1", "FAKESECRETVALUE2", "FAKESECRETVALUE3",
	} {
		if strings.Contains(blob, secret) {
			t.Errorf("glued secret %q leaked:\n%s", secret, blob)
		}
	}
	// The sensitive signal itself must survive redaction.
	if tmpl.Verdict != VerdictSensitive {
		t.Errorf("verdict = %s, want sensitive (signal lost)", tmpl.Verdict)
	}
}

func TestH19FullwidthAndFormatAggregation(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, `{"id":1,"name":"n"}`),
		ex("ａｌｉｃｅ", "ＧＥＴ", "http://lab/api/pro\u200bjects", 200, `{"id":2,"name":"m"}`),
		ex("alice\u200b", "GET", "http://lab/api/projects", 200, `{"id":3,"name":"o"}`),
	})
	tmpl := only(t, templates)
	if tmpl.Verdict != VerdictUniform {
		t.Fatalf("verdict = %s, want uniform: %+v", tmpl.Verdict, tmpl)
	}
	if len(tmpl.Identities) != 1 || tmpl.Identities[0] != "alice" {
		t.Fatalf("identities = %v, want [alice]", tmpl.Identities)
	}
	if tmpl.Method != "GET" || tmpl.Template != "/api/projects" {
		t.Fatalf("method/template = %q %q", tmpl.Method, tmpl.Template)
	}
}

func TestH19BidiFormatCharsNeverRecorded(t *testing.T) {
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice\u202e", "GET", "http://lab/api/pro\u202ejects", 200,
			"{\"na\u202eme\":\"n\",\"password\":\"x\"}"),
	}))
	blob := tmpl.Template + "|" + strings.Join(tmpl.Identities, ",") +
		"|" + tmpl.Detail()
	for _, fields := range tmpl.FieldsByID {
		blob += "|" + strings.Join(fields, ",")
	}
	if strings.ContainsRune(blob, '\u202e') {
		t.Errorf("bidi override recorded verbatim:\n%q", blob)
	}
}
