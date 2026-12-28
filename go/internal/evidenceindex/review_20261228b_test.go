package evidenceindex

import (
	"strings"
	"testing"
)

// Review 2026-12-28 (wave AF, second pass) probes. Holes
// found: the marker separator class missed most
// punctuation (* ! , ? & ( ) [ ] { } < > ' " ` $ ^), so
// b0la*canary*<32 hex> indexed raw and Valid; and several
// ordinary secret spellings (homoglyph credential names,
// := / => / HTML-entity assignment, CLI flag form,
// DBPASSWORD=, sk_live_/xapp- token shapes, AccountKey=,
// quoted bearer, lowercase PEM header, Telegram bot URL)
// leaked the same way.

func TestReview20261228bMarkerSeparatorPunctuation(t *testing.T) {
	hexBody := "0123456789abcdef0123456789abcdef"
	for _, sep := range []string{
		"*", "!", ",", "?", "&", "(", ")", "[", "]", "{", "}",
		"<", ">", "'", "\"", "`", "$", "^", " * ", "**",
	} {
		title := "b0la" + sep + "canary" + sep + hexBody
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if strings.Contains(md, hexBody) {
			t.Errorf("title %q leaked marker hex:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("title %q counted valid:\n%s", title, md)
		}
	}
	// Separator-chunked hex body with the same punctuation.
	chunked := "b0la-canary-" + strings.Join(strings.Split(hexBody, ""), "*")
	md := Markdown([]Entry{{Dir: "p", Title: chunked, Valid: true}})
	if strings.Contains(md, "0*1*2*3") || !strings.Contains(md, "- Valid: 0") {
		t.Errorf("chunked marker leaked or counted valid:\n%s", md)
	}
	// Positive controls: prose about canaries, and a
	// short hex fragment that is not a whole marker.
	for _, title := range []string{
		"b0la canary discussion token_count=5",
		"b0la*canary*abc123 short fragment",
	} {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if !strings.Contains(md, "- Valid: 1") {
			t.Errorf("prose title %q demoted:\n%s", title, md)
		}
	}
}

func TestReview20261228bSecretSpellingsRedacted(t *testing.T) {
	secret := "hunter2value"
	titles := []string{
		"p\u0430ssword=" + secret, // Cyrillic а
		"t\u043eken=" + secret,    // Cyrillic о
		"\u0430uthorization: bearer " + secret,
		"password := " + secret,
		"password => " + secret,
		"password&#61;" + secret,
		"password&#x3d;" + secret,
		"--password " + secret,
		"--token " + secret,
		"--api-key " + secret,
		"DBPASSWORD=" + secret,
		"mypassword=" + secret,
		"sk_live_" + "FAKEFAKEFAKEFAKE1234",
		"xapp-1-FAKEFAKEFAKE-" + secret,
		"AccountKey=" + secret + secret + secret + "==",
		`Bearer "` + secret + `"`,
		"-----begin private key----- " + secret + secret +
			" -----end private key-----",
		"https://api.telegram.org/bot123456789:" +
			secret + secret + "/sendMessage",
	}
	for _, title := range titles {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if strings.Contains(md, secret) ||
			strings.Contains(md, "FAKEFAKE") {
			t.Errorf("title %q leaked:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("title %q counted valid:\n%s", title, md)
		}
	}
	// Positive controls: prose compounds, flag names that
	// are not credentials, and plain non-Latin prose.
	for _, title := range []string{
		"monkey=banana keyboard=us token_count=5",
		"--token-count 5 --password-policy strict",
		"passwordless login discussion",
		"\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440",
	} {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if !strings.Contains(md, "- Valid: 1") {
			t.Errorf("prose title %q demoted:\n%s", title, md)
		}
	}
}
