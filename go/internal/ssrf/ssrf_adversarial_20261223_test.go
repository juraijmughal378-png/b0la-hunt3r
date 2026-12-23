package ssrf

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 adversarial review (Lane Y): fullwidth and
// tab-encoded metadata hosts judging external/invisible,
// file: URLs invisible, and secret-shaped endpoint
// segments/hosts, parameter names and email identities
// printing verbatim (Detail included, hand-built too).

func TestAdversarialEncodedMetadataHosts(t *testing.T) {
	for value, want := range map[string]string{
		"http://１６９.254.169.254/latest":    VerdictMetadataEndpointReferenced,
		"http://169.254.169.254%09/latest": VerdictMetadataEndpointReferenced,
		"http://0177.0.0.1%09/admin":       VerdictInternalHostReferenced,
		"file:///etc/passwd":               VerdictInternalHostReferenced,
		"file:/etc/passwd":                 VerdictInternalHostReferenced,
		"FILE://localhost/etc/passwd":      VerdictInternalHostReferenced,
		"http://8.8.8.8/":                  VerdictURLParamServed,
	} {
		entries := Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/proxy", 200,
				`{"url":"`+value+`"}`),
		})
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Errorf("%s entries = %+v, want %s", value, entries, want)
		}
	}
}

func TestAdversarialSecretShapesRedacted(t *testing.T) {
	secret := "ghp_" + "abcdefghij"
	entries := Analyze([]models.Exchange{
		exchange("alice@example.test", "GET",
			"https://"+secret+".example.com/fetch/"+secret+"?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	joined := entries[0].Endpoint + " " + strings.Join(entries[0].Identities, ",") +
		" " + entries[0].Detail()
	if strings.Contains(joined, secret) || strings.Contains(joined, "alice@example.test") {
		t.Errorf("secret/email leaked: %s", joined)
	}
	hand := Entry{
		Method: "GET", Verdict: VerdictInternalHostReferenced,
		Endpoint:   "https://app.example.com/fetch/" + secret,
		Param:      secret + "url",
		Identities: []string{"alice@example.test"},
		Hits:       1, Statuses: []int{200},
	}
	if d := hand.Detail(); strings.Contains(d, secret) ||
		strings.Contains(d, "alice@example.test") {
		t.Errorf("hand-built Detail leaked: %s", d)
	}
	// Pin: ordinary Detail still names endpoint and param.
	plain := Entry{
		Method: "GET", Verdict: VerdictURLParamServed,
		Endpoint: "https://app.example.com/fetch", Param: "image_url",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
	}
	if d := plain.Detail(); !strings.Contains(d, "https://app.example.com/fetch") ||
		!strings.Contains(d, `"image_url"`) || !strings.Contains(d, "alice") {
		t.Errorf("plain Detail mangled: %s", d)
	}
}
