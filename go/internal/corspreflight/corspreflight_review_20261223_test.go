package corspreflight

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 adversarial review, Lane X.

// A padded recorded URL is the same endpoint a browser
// navigates to; it used to fail parsing and vanish from
// the inventory.
func TestReview23PaddedURL(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", " https://api.example.test/items ", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed ||
		e.Endpoint != "https://api.example.test/items" {
		t.Fatalf("entry = %+v", e)
	}
}

// Reflection shapes that were invisible: a single-label
// intranet origin, a trailing root dot on the reflected
// host, semicolon-less numeric entities, and origin
// parameters carried in XML or multipart bodies. A
// longer host sharing the prefix stays excluded, and
// the bare word "null" stays unmeaningful.
func TestReview23ReflectionShapes(t *testing.T) {
	reflected := []struct{ name, url, req, resp string }{
		{"single-label host",
			"https://api.example.test/a?origin=https://intranet", "",
			`{"allowed":"https://intranet"}`},
		{"trailing root dot",
			"https://api.example.test/a?origin=https://evil.example.test", "",
			"allowed https://evil.example.test. done"},
		{"semicolon-less entities",
			"https://api.example.test/a?origin=https://evil.example.test", "",
			"allowed https:&#47&#47evil.example.test done"},
		{"xml element",
			"https://api.example.test/a",
			"<request><origin>https://evil.example.test</origin></request>",
			"allowed https://evil.example.test done"},
		{"xml attribute",
			"https://api.example.test/a",
			`<request origin="https://evil.example.test"/>`,
			"allowed https://evil.example.test done"},
		{"multipart field",
			"https://api.example.test/a",
			"--b\r\nContent-Disposition: form-data; name=\"origin\"\r\n\r\nhttps://evil.example.test\r\n--b--\r\n",
			"allowed https://evil.example.test done"},
	}
	for _, c := range reflected {
		got := Analyze([]models.Exchange{ex("alice", "GET", c.url, 200, c.req, c.resp)})
		if len(got) != 1 || got[0].Verdict != VerdictOriginParamReflected {
			t.Fatalf("%s: got %+v", c.name, got)
		}
	}
	quiet := []struct{ name, url, req, resp string }{
		{"longer host", "https://api.example.test/a?origin=https://evil.example.test", "",
			"allowed https://evil.example.test.evil.test done"},
		{"null word", "https://api.example.test/a?origin=null", "",
			`{"allowed":null}`},
		{"multipart file part", "https://api.example.test/a",
			"--b\r\nContent-Disposition: form-data; name=\"origin\"; filename=\"x.txt\"\r\n\r\nhttps://evil.example.test\r\n--b--\r\n",
			"allowed https://evil.example.test done"},
		{"xml other element", "https://api.example.test/a",
			"<request><name>https://evil.example.test</name></request>",
			"allowed https://evil.example.test done"},
	}
	for _, c := range quiet {
		if got := Analyze([]models.Exchange{ex("alice", "GET", c.url, 200, c.req, c.resp)}); len(got) != 0 {
			t.Fatalf("%s: got %+v, want quiet", c.name, got)
		}
	}
}

// Credential-pair segments/labels (camelCase *key
// compounds) and dotless email shapes must not print in
// the endpoint, identities or Detail.
func TestReview23CredentialPairRedaction(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("sessionKey=huntersecret", "OPTIONS",
			"https://api.example.test/sessionKey=huntersecret/alice@intranet/monkey=banana",
			200, "", ""),
	})
	e := only(t, got)
	joined := e.Endpoint + e.Detail() + strings.Join(e.Identities, ",")
	if strings.Contains(joined, "huntersecret") ||
		strings.Contains(joined, "alice@intranet") {
		t.Fatalf("credential/email leakage: %q", joined)
	}
	if !strings.Contains(e.Endpoint, "monkey=banana") {
		t.Fatalf("ordinary segment redacted: %q", e.Endpoint)
	}
}

// A hand-built entry cannot mint an unbounded Detail
// line: identities/statuses cap and de-duplicate, and a
// negative hit count clamps.
func TestReview23DetailBounded(t *testing.T) {
	ids := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		ids = append(ids, fmt.Sprintf("user%03d", i))
	}
	hand := Entry{Method: "OPTIONS", Endpoint: "https://api.example.test/a",
		Verdict: VerdictPreflightServed, Identities: ids, Hits: -5,
		Statuses: make([]int, 500)}
	detail := hand.Detail()
	if len(detail) > 2000 {
		t.Fatalf("detail unbounded: %d bytes", len(detail))
	}
	if strings.Contains(detail, "-5 hit") || !strings.Contains(detail, "0 hit(s)") {
		t.Fatalf("hits not clamped: %q", detail)
	}
	if strings.Contains(detail, "user100") {
		t.Fatalf("identities not capped: %q", detail)
	}
}
