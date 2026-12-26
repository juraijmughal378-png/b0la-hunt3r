package ssrf

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, rawURL string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: rawURL, Status: status}
}

// Disguised method/parameter spellings (math-bold,
// fullwidth) must inventory like the plain spelling.
func TestReviewDisguisedMethodAndParam(t *testing.T) {
	for _, method := range []string{"𝐆𝐄𝐓", "ＧＥＴ", "ⒼⒺⓉ"} {
		entries := Analyze([]models.Exchange{reviewEx("alice", method,
			"https://app.example/import?url=http://169.254.169.254/", 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMetadataEndpointReferenced || entries[0].Method != "GET" {
			t.Fatalf("method %q: got %+v", method, entries)
		}
	}
	for _, param := range []string{"ｕｒｌ", "𝐮𝐫𝐥", "ⓤⓡⓛ"} {
		entries := Analyze([]models.Exchange{reviewEx("alice", "GET",
			"https://app.example/import?"+param+"=169.254.169.254", 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMetadataEndpointReferenced {
			t.Fatalf("param %q: got %+v", param, entries)
		}
	}
	// Positive control: plain spelling unchanged.
	entries := Analyze([]models.Exchange{reviewEx("alice", "GET",
		"https://app.example/import?url=http://169.254.169.254/", 200)})
	if len(entries) != 1 || entries[0].Param != "url" {
		t.Fatalf("control: %+v", entries)
	}
}

// Credential-pair, dotless-email, secret-prefixed and
// comma-forged identity labels must not print verbatim.
func TestReviewIdentityLeaks(t *testing.T) {
	for _, id := range []string{"alice@localhost", "password=hunter2secret",
		"alice:hunter2secret", "whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
		entries := Analyze([]models.Exchange{reviewEx(id, "GET",
			"https://app.example/import?url=http://169.254.169.254/", 200)})
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		for _, leak := range []string{"alice@localhost", "hunter2secret",
			"whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("identity %q leaked %q: %s", id, leak, joined)
			}
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice", "GET",
		"https://app.example/import?url=http://169.254.169.254/", 200)})
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("control identity: %+v", entries[0].Identities)
	}
	// A secret-shaped parameter name must not print either.
	entries = Analyze([]models.Exchange{reviewEx("alice", "GET",
		"https://app.example/import?whsec_abc123def456=http://169.254.169.254/", 200)})
	if strings.Contains(entries[0].Param+entries[0].Detail(), "abc123def456") {
		t.Fatalf("param leaked: %+v", entries[0])
	}
}

// One origin spelled four ways is one entry: inet_aton,
// leading-zero default port and punycode spellings group.
func TestReviewEndpointOriginSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "http://2130706433/import?url=http://169.254.169.254/", 200),
		reviewEx("alice", "GET", "http://127.0.0.1/import?url=http://169.254.169.254/", 200),
		reviewEx("alice", "GET", "http://app.example:080/import?url=http://169.254.169.254/", 200),
		reviewEx("alice", "GET", "http://app.example/import?url=http://169.254.169.254/", 200),
		reviewEx("alice", "GET", "https://xn--bcher-kva.example/import?url=http://169.254.169.254/", 200),
		reviewEx("alice", "GET", "https://bücher.example/import?url=http://169.254.169.254/", 200),
	})
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3 grouped origins: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if e.Hits != 2 {
			t.Fatalf("entry %+v hits != 2", e)
		}
	}
}

// A hand-built entry must not claim a refusal the statuses
// contradict, print negative hits or duplicate statuses.
func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Method: "GET", Endpoint: "https://app.example/import",
		Verdict: VerdictURLParamRefused, Param: "url",
		Identities: []string{"alice", "alice"}, Hits: -3,
		Statuses: []int{200, 200, 999}}.Detail()
	if strings.Contains(d, "every recorded attempt was refused") ||
		strings.Contains(d, "-3") || strings.Contains(d, "200, 200") {
		t.Fatalf("hand-built detail overclaims: %s", d)
	}
	d = Entry{Method: "GET", Endpoint: "https://app.example/import",
		Verdict: VerdictURLParamServed, Param: "url", Hits: 1,
		Statuses: []int{403}}.Detail()
	if strings.Contains(d, "was served 2xx") {
		t.Fatalf("served claim without 2xx: %s", d)
	}
	// Positive control: consistent refused entry keeps wording.
	d = Entry{Method: "GET", Endpoint: "https://app.example/import",
		Verdict: VerdictURLParamRefused, Param: "url", Hits: 2,
		Statuses: []int{403, 404}}.Detail()
	if !strings.Contains(d, "every recorded attempt was refused 4xx") {
		t.Fatalf("control detail changed: %s", d)
	}
}
