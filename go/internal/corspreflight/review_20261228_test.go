package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave G audit: XML CDATA origin values and
// credential-prefixed host/identity leakage.
func TestReview20261228(t *testing.T) {
	// An origin carried in an XML CDATA section is the
	// same parameter a server reads as plain element
	// text; reflected, it must judge.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:          "https://a.test/x",
		RequestBody:  "<root><origin><![CDATA[https://evil.test]]></origin></root>",
		ResponseBody: "see https://evil.test ok"}})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("CDATA origin evaded reflection check: %+v", entries)
	}
	// Controls: plain XML origin still judges, and a
	// CDATA value under a non-origin element stays quiet.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:          "https://a.test/x",
		RequestBody:  "<root><origin>https://evil.test</origin></root>",
		ResponseBody: "see https://evil.test ok"}})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("plain XML origin lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:          "https://a.test/x",
		RequestBody:  "<root><note><![CDATA[https://evil.test]]></note></root>",
		ResponseBody: "see https://evil.test ok"}})
	if len(entries) != 0 {
		t.Errorf("non-origin CDATA invented a reflection: %+v", entries)
	}
	// Credential-prefixed host labels and identity labels
	// must not print the value half (frameguard host
	// parity, 2026-12-26).
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "token-abcdefghij", Method: "OPTIONS", Status: 204,
		URL: "https://token-abcdefghij.test/x"}})
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint, "abcdefghij") ||
		strings.Contains(strings.Join(entries[0].Identities, ","), "abcdefghij") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("credential-prefixed host/identity leaked: %+v", entries)
	}
	// Control: an ordinary credential-named host label
	// and identity survive.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "OPTIONS", Status: 204,
		URL: "https://password-reset.test/x"}})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "password-reset") ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Errorf("ordinary host/identity redacted: %+v", entries)
	}
}
