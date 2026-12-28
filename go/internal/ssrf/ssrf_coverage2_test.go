package ssrf

import (
	"net"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were rank's inconclusive and
// default cases, Detail's default sentence,
// onlyRefused's empty list, validHost's empty and "0"
// forms, isAllNumericLabels' empty label, the label
// regex rejection, classifyIP's 0.x range, and
// parseLooseIP/parseIPPart's rejection shapes.
func TestRankAndOnlyRefused(t *testing.T) {
	if got := rank(VerdictURLParamInconclusive); got != 3 {
		t.Fatalf("rank(inconclusive) = %d, want 3", got)
	}
	if got := rank("not_a_verdict"); got != 4 {
		t.Fatalf("rank(unknown) = %d, want 4", got)
	}
	if onlyRefused(nil) {
		t.Fatalf("empty status list must not be only-refused")
	}
}

func TestDetailDefault(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "https://app.example.test/import", Verdict: VerdictURLParamInconclusive,
		Param: "url", Hits: 1, Identities: []string{"alice"}, Statuses: []int{500}}
	if got := e.Detail(); !strings.Contains(got, "cannot be judged from the recording alone") {
		t.Fatalf("default detail = %q", got)
	}
}

func TestValidHostEdges(t *testing.T) {
	if validHost("", true) {
		t.Fatalf("empty host must be invalid")
	}
	if !validHost("0", false) {
		t.Fatalf("\"0\" is the unspecified-address shorthand and must be valid")
	}
	if isAllNumericLabels("1..2") {
		t.Fatalf("empty label must not be all-numeric")
	}
	if validHost("exa!mple.com", true) {
		t.Fatalf("bang label must be invalid")
	}
	// Underscores are allowed by the label rule.
	if !validHost("exa_mple.com", true) {
		t.Fatalf("underscore label must be valid")
	}
	if !validHost("example.com", true) {
		t.Fatalf("plain host must be valid")
	}
}

func TestClassifyIPZeroRange(t *testing.T) {
	if got := classifyIP(net.ParseIP("0.1.2.3")); got != categoryInternal {
		t.Fatalf("0.1.2.3 = %v, want internal", got)
	}
	if got := classifyIP(net.ParseIP("8.8.8.8")); got != categoryExternal {
		t.Fatalf("8.8.8.8 = %v, want external", got)
	}
}

func TestParseLooseIPRejections(t *testing.T) {
	if _, ok := parseLooseIP("1.2.3.4.5"); ok {
		t.Fatalf("five parts must be rejected")
	}
	if _, ok := parseLooseIP("1.2.3.999"); ok {
		t.Fatalf("part over 255 must be rejected")
	}
	if _, ok := parseLooseIP("127.1.2.16777216"); ok {
		t.Fatalf("last part overflowing its bytes must be rejected")
	}
	if ip, ok := parseLooseIP("2130706433"); !ok || !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("integer loopback = %v, %v", ip, ok)
	}
	if _, ok := parseLooseIP("42"); ok {
		t.Fatalf("small single integer must be rejected")
	}
}

func TestParseIPPartRejections(t *testing.T) {
	if _, ok := parseIPPart(""); ok {
		t.Fatalf("empty part must be rejected")
	}
	if _, ok := parseIPPart("0x"); ok {
		t.Fatalf("bare 0x must be rejected")
	}
	if _, ok := parseIPPart("08"); ok {
		t.Fatalf("8 is not an octal digit and must be rejected")
	}
	if v, ok := parseIPPart("0x7f"); !ok || v != 127 {
		t.Fatalf("0x7f = %d, %v", v, ok)
	}
	if v, ok := parseIPPart("0177"); !ok || v != 127 {
		t.Fatalf("0177 octal = %d, %v", v, ok)
	}
}

func TestAnalyzeSortEndpointTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET", "https://app.example.test/z/import?url=http://169.254.169.254/latest/", 200, ""),
		exchange("alice", "GET", "https://app.example.test/a/import?url=http://169.254.169.254/latest/", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if !strings.Contains(entries[0].Endpoint, "/a/import") || !strings.Contains(entries[1].Endpoint, "/z/import") {
		t.Fatalf("order = %s, %s", entries[0].Endpoint, entries[1].Endpoint)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were endpointAndQuery's
// unparseable-URL guard, bodyParams' malformed-JSON
// guard, its 6-level walk depth bound and its
// no-"="-form guard, extractHost's empty and
// whitespace values, extractHostOnce's invalid-host
// and userinfo paths, and parseLooseIP's over-255
// part.
func TestEndpointAndQueryUnparseable(t *testing.T) {
	endpoint, params := endpointAndQuery("http://[::1")
	if endpoint != "" || params != nil {
		t.Fatalf("unparseable = (%q, %+v)", endpoint, params)
	}
}

func TestBodyParamsEdges(t *testing.T) {
	if got := bodyParams(`{"a": `); len(got) != 0 {
		t.Fatalf("malformed JSON = %+v", got)
	}
	if got := bodyParams("nonsense"); got != nil {
		t.Fatalf("no-= form = %+v", got)
	}
	// A string nested deeper than the 64-level walk
	// bound (raised from 6, review 2026-12-28) is never
	// recorded.
	deep := `{"g":"http://169.254.169.254/"}`
	for i := 0; i < 70; i++ {
		deep = `{"a":` + deep + `}`
	}
	for _, p := range bodyParams(deep) {
		if p.value == "http://169.254.169.254/" {
			t.Fatalf("deep value must be cut off: %+v", p)
		}
	}
	// A shallow string is recorded.
	shallow := bodyParams(`{"url": "http://169.254.169.254/"}`)
	if len(shallow) != 1 || shallow[0].value != "http://169.254.169.254/" {
		t.Fatalf("shallow = %+v", shallow)
	}
}

func TestExtractHostEdges(t *testing.T) {
	if host, ok := extractHost(" ", true, false); ok || host != "" {
		t.Fatalf("blank = (%q, %v)", host, ok)
	}
	if host, ok := extractHost("a b", true, false); ok || host != "" {
		t.Fatalf("space = (%q, %v)", host, ok)
	}
	// Absolute URL with an invalid hostname.
	if host, ok := extractHost("http://!bad/", true, false); ok || host != "" {
		t.Fatalf("invalid host = (%q, %v)", host, ok)
	}
	// Protocol-relative URL with an invalid hostname.
	if host, ok := extractHost("//!", true, false); ok || host != "" {
		t.Fatalf("invalid proto-relative = (%q, %v)", host, ok)
	}
	// Bare host with userinfo: the userinfo is dropped.
	if host, ok := extractHost("user@internal.example", true, false); !ok || host != "internal.example" {
		t.Fatalf("userinfo = (%q, %v)", host, ok)
	}
	// Percent-encoded absolute URL decodes then parses.
	if host, ok := extractHost("http%3A%2F%2F169.254.169.254%2F", false, false); !ok || host != "169.254.169.254" {
		t.Fatalf("encoded = (%q, %v)", host, ok)
	}
}

func TestParseLooseIPEdges(t *testing.T) {
	if _, ok := parseLooseIP("999.1.1.1"); ok {
		t.Fatalf("over-255 part must not parse")
	}
	if ip, ok := parseLooseIP("2130706433"); !ok || ip.String() != "127.0.0.1" {
		t.Fatalf("single int = (%v, %v)", ip, ok)
	}
	if _, ok := parseLooseIP("1.2.3.4.5"); ok {
		t.Fatalf("five parts must not parse")
	}
}
