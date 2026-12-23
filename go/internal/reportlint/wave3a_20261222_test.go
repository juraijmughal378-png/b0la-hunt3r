package reportlint

import (
	"strings"
	"testing"
)

// Wave3A 2026-12-22: injection + secret-echo review.
// Fixtures are built by concatenation so no literal secret
// shape ships in source (see fake_credential_fixtures).

// Secret shapes that shipped unscanned: other GitHub token
// prefixes, provider keys, webhook URLs, basic-auth URLs,
// Basic/Cookie headers and bare query credentials. Every
// one must error by redacted location, never echoed.
func TestWave3aNewSecretShapesFlagged(t *testing.T) {
	secrets := map[string]string{
		"github_oauth":   "gh" + "o_" + strings.Repeat("aB3x", 9),
		"github_user":    "gh" + "u_" + strings.Repeat("aB3x", 9),
		"github_server":  "gh" + "s_" + strings.Repeat("aB3x", 9),
		"github_refresh": "gh" + "r_" + strings.Repeat("aB3x", 9),
		"gitlab":         "gl" + "pat-" + strings.Repeat("aB3x-", 5),
		"npm":            "np" + "m_" + strings.Repeat("aB3x", 9),
		"google_api":     "AI" + "za" + strings.Repeat("aB3x-_", 6),
		"stripe_secret":  "s" + "k_" + "live_" + strings.Repeat("aB3x", 6),
		"stripe_rk":      "r" + "k_" + "test_" + strings.Repeat("aB3x", 6),
		"slack_webhook": "https://hooks." + "slack.com/services/" +
			"T" + strings.Repeat("A1", 5) + "/B" + strings.Repeat("C2", 5) +
			"/" + strings.Repeat("dE3", 8),
		"discord_webhook": "https://discord.com/api/" + "webhooks/" +
			strings.Repeat("1234567890", 2) + "/" + strings.Repeat("aB3x-_", 8),
		"pgp_private": "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----",
		"basic_auth_url": "https://admin:" + "hunter2x" +
			"@staging.example.com/api/orders/1",
		"authorization_basic": "Authorization: Bas" + "ic " +
			strings.Repeat("YWRtaW46", 3) + "aHVudGVyMng=",
		"cookie_header": "Cookie: session=" + strings.Repeat("aB3x", 6),
		"set_cookie":    "Set-Cookie: sid=" + strings.Repeat("aB3x", 6) + "; HttpOnly",
		"query_token":   "/callback?tok" + "en=" + strings.Repeat("aB3x", 4),
		"query_session": "/home?sess" + "ion=" + strings.Repeat("aB3x", 4),
	}
	for name, secret := range secrets {
		t.Run(name, func(t *testing.T) {
			doc := cleanDoc()
			doc.Body = "captured value: " + secret + " end"
			r := Lint(doc)
			if r.Pass() || !r.HasCode(CodeSecretShaped) {
				t.Fatalf("must error, got %v", codes(r))
			}
			for _, is := range r.Issues {
				if strings.Contains(is.Message, secret) ||
					strings.Contains(is.Message, "hunter2x") {
					t.Fatalf("secret echoed in message: %q", is.Message)
				}
			}
		})
	}
}

// The prose/redaction forms of the new shapes stay clean:
// a gate that flags its own documentation gets disabled.
func TestWave3aNewShapeProseNotFlagged(t *testing.T) {
	for _, body := range []string{
		"Authorization: Basic authentication is used on the admin route.",
		"Cookie: session=[redacted] in the captured request.",
		"The cookie: name=value pair was not sent by the attacker.",
		"Example only: https://user:" + "password" + "@host.example/path",
		"Redirect to /callback?token=[redacted] after login.",
		"Listing /api/orders?page=2&sort=asc&token=expired is refused.",
	} {
		doc := cleanDoc()
		doc.Body = body
		if r := Lint(doc); r.HasCode(CodeSecretShaped) {
			t.Errorf("prose %q false positive: %+v", body, r.Issues)
		}
	}
}

// A finding id is republished in Issue.FindingID and in
// scan locations: control/ESC/bidi/bracket or oversized
// ids are log/terminal injection and must be redacted the
// same way secret-shaped ids already are.
func TestWave3aFindingIDLogInjectionRedacted(t *testing.T) {
	for _, id := range []string{
		"F-1\x1b[2JFAKE", "F-1\nFAKE LOG LINE", "F-1\rFAKE",
		"F-1\u202eFAKE", "F-1].body", "F[1", strings.Repeat("A", 500),
		"F-1\x00", "F-1\tFAKE",
	} {
		doc := cleanDoc()
		doc.Findings[0].ID = id
		doc.Findings[0].Description = "captured: " + "gh" + "p_" +
			strings.Repeat("aB3", 12)
		r := Lint(doc)
		if !r.HasCode(CodeSecretShaped) {
			t.Fatalf("id %q: secret not flagged: %+v", id, r.Issues)
		}
		for _, is := range r.Issues {
			if strings.Contains(is.Message, id) || is.FindingID == id {
				t.Errorf("raw id %q republished in %+v", id, is)
			}
		}
	}
	// Normal ids still pass verbatim.
	doc := cleanDoc()
	doc.Findings[0].ID = "F-001"
	doc.Findings[0].Description = "captured: " + "gh" + "p_" +
		strings.Repeat("aB3", 12)
	found := false
	for _, is := range Lint(doc).Issues {
		if is.Code == CodeSecretShaped && is.FindingID == "F-001" &&
			strings.Contains(is.Message, "findings[F-001].description") {
			found = true
		}
	}
	if !found {
		t.Error("normal finding id no longer verbatim in scan location")
	}
}

// Hand-built SARIF messages: ESC/bidi/control content is
// terminal injection for code-scanning consumers that
// print decoded messages; redact whole, keep normal text.
func TestWave3aSARIFMessageControlRedacted(t *testing.T) {
	for _, msg := range []string{
		"endpoint is empty\x1b[2JFAKE", "endpoint\u202eempty",
		"endpoint\x00empty", "endpoint\x07empty",
	} {
		data, err := MarshalIssuesSARIFJSON([]Issue{{
			Severity: SeverityError, Code: CodeMissingEndpoint,
			FindingID: "F-001", Message: msg,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "FAKE") ||
			!strings.Contains(string(data), "[redacted]") {
			t.Errorf("control message not redacted in SARIF: %s", data)
		}
	}
	data, err := MarshalIssuesSARIFJSON([]Issue{{
		Severity: SeverityError, Code: CodeMissingEndpoint,
		FindingID: "F-001", Message: "endpoint is empty",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "endpoint is empty") {
		t.Errorf("normal SARIF message lost: %s", data)
	}
}
