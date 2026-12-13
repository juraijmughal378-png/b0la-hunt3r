package samlguard

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage-hardening tests for the branches the original
// suite did not reach: unusable URLs, oversized inputs,
// sorting/aggregation order, base64 transport artefacts,
// matrix parameters and ID-shaped path segments.

func TestCoverageAnalyzeSkipsUnusableURLs(t *testing.T) {
	body := "SAMLResponse=" + url.QueryEscape(b64(unsignedXML)) +
		"&RelayState=" + url.QueryEscape("https://evil.example.net/")
	for _, raw := range []string{
		"",                                 // no URL at all
		"/saml/acs",                        // relative: no host to judge against
		"://missing-scheme",                // unparseable
		"https://app.example.test/%zz",     // invalid percent-escape in path
		"https://app.example.test/healthy", // parseable but carries no SAML shape
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200, URL: raw, RequestBody: body},
		})
		if raw == "https://app.example.test/healthy" {
			// The body does carry SAML shapes, so this one must
			// be inventoried; it is the control case.
			if len(entries) == 0 {
				t.Fatalf("control URL %q produced no entries", raw)
			}
			continue
		}
		if len(entries) != 0 {
			t.Fatalf("URL %q: entries = %+v, want none", raw, entries)
		}
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("Analyze(empty) = %+v", entries)
	}
}

func TestCoverageSortingLoudMethodTemplateVerdict(t *testing.T) {
	unsigned := "SAMLResponse=" + url.QueryEscape(b64(unsignedXML))
	signed := "SAMLResponse=" + url.QueryEscape(b64(signedXML))
	relay := "RelayState=" + url.QueryEscape("https://evil.example.net/")
	mk := func(method, path, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: method, Status: 200,
			URL: "https://app.example.test" + path, RequestBody: body}
	}
	// Deliberately scrambled input order.
	entries := Analyze([]models.Exchange{
		mk("GET", "/saml/acs", signed),    // quiet: last despite GET
		mk("POST", "/saml/acs", unsigned), // loud POST, later template
		mk("POST", "/saml/acs", relay),    // loud POST, verdict sorts before unsigned
		mk("POST", "/a-first", unsigned),  // loud POST, earlier template
		mk("GET", "/saml/acs", unsigned),  // loud GET: first
	})
	type key struct{ method, template, verdict string }
	want := []key{
		{"GET", "/saml/acs", VerdictUnsignedAssertionShape},
		{"POST", "/a-first", VerdictUnsignedAssertionShape},
		{"POST", "/saml/acs", VerdictRelayStateExternal},
		{"POST", "/saml/acs", VerdictUnsignedAssertionShape},
		{"GET", "/saml/acs", VerdictSignedAssertionShape},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		got := key{entries[i].Method, entries[i].Template, entries[i].Verdict}
		if got != w {
			t.Fatalf("entries[%d] = %+v, want %+v (all: %+v)", i, got, w, entries)
		}
	}
}

func TestCoverageAggregationNormalisesMethodAndDedupes(t *testing.T) {
	unsigned := "SAMLResponse=" + url.QueryEscape(b64(unsignedXML))
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "bob", Method: " post ", Status: 302,
			URL: "https://app.example.test/saml/acs", RequestBody: unsigned},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://other.example.test/saml/acs", RequestBody: unsigned},
		{IdentityLabel: "bob", Method: "Post", Status: 302,
			URL: "https://app.example.test/saml/acs", RequestBody: unsigned},
	})
	// Scheme/host do not split a group; method spelling does not either.
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Method != "POST" || e.Hits != 3 ||
		strings.Join(e.Identities, ",") != "alice,bob" ||
		len(e.Statuses) != 2 || e.Statuses[0] != 200 || e.Statuses[1] != 302 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestCoverageRelayStateAggregationAndHostShapes(t *testing.T) {
	mk := func(identity string, status int, relay string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: "POST", Status: status,
			URL:         "https://app.example.test/saml/acs",
			RequestBody: "RelayState=" + url.QueryEscape(relay)}
	}
	entries := Analyze([]models.Exchange{
		mk("bob", 302, "https://b-evil.example.net/landing"),
		mk("alice", 200, "//a-evil.example.net/landing"), // protocol-relative
		mk("bob", 302, "https://B-EVIL.example.net/again"),
		// None of these is external:
		mk("alice", 200, "/dashboard"),
		mk("alice", 200, "dashboard"),
		mk("alice", 200, "#fragment"),
		mk("alice", 200, "https://APP.example.test/home"), // same host, other case
		mk("alice", 200, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	ext := &entries[0]
	if ext.Hits != 3 || ext.Hosts[0] != "a-evil.example.net" ||
		ext.Hosts[1] != "b-evil.example.net" ||
		strings.Join(ext.Identities, ",") != "alice,bob" {
		t.Fatalf("external entry = %+v", *ext)
	}
	if d := ext.Detail(); !strings.Contains(d, "a-evil.example.net") ||
		!strings.Contains(d, "b-evil.example.net") ||
		strings.Contains(d, "landing") {
		t.Fatalf("detail = %s", d)
	}
}

func TestCoverageExternalHostTable(t *testing.T) {
	cases := []struct{ relay, target, want string }{
		{"https://evil.example.net/x", "app.example.test", "evil.example.net"},
		{"//evil.example.net/x", "app.example.test", "evil.example.net"},
		{"  https://EVIL.example.net/x  ", "app.example.test", "evil.example.net"},
		// Userinfo trick: the real host is after the '@'.
		{"https://app.example.test@evil.example.net/", "app.example.test", "evil.example.net"},
		{"https://app.example.test/home", "app.example.test", ""},
		{"https://APP.example.test/home", "app.example.test", ""},
		{"/relative/path", "app.example.test", ""},
		{"relative", "app.example.test", ""},
		{"", "app.example.test", ""},
		{"://broken", "app.example.test", ""},
		{"https:///no-host", "app.example.test", ""},
		{"mailto:someone@evil.example.net", "app.example.test", ""},
		{"https:evil.example.net", "app.example.test", ""}, // no authority component
	}
	for _, c := range cases {
		if got := externalHost(c.relay, c.target); got != c.want {
			t.Errorf("externalHost(%q, %q) = %q, want %q", c.relay, c.target, got, c.want)
		}
	}
}

func TestCoveragePlaintextVariants(t *testing.T) {
	req := "SAMLRequest=" + url.QueryEscape(b64(`<samlp:AuthnRequest/>`))
	cases := []struct {
		name string
		ex   models.Exchange
		want bool // plaintext verdict present
	}{
		{"http request external", models.Exchange{Method: "POST", Status: 200,
			URL: "http://app.example.test/saml/sso", RequestBody: req}, true},
		{"uppercase scheme", models.Exchange{Method: "POST", Status: 200,
			URL: "HTTP://app.example.test/saml/sso", RequestBody: req}, true},
		{"https exempt", models.Exchange{Method: "POST", Status: 200,
			URL: "https://app.example.test/saml/sso", RequestBody: req}, false},
		{"relaystate only over http", models.Exchange{Method: "POST", Status: 200,
			URL:         "http://app.example.test/saml/acs",
			RequestBody: "RelayState=" + url.QueryEscape("/home")}, false},
		{"localhost", models.Exchange{Method: "POST", Status: 200,
			URL: "http://localhost/saml/sso", RequestBody: req}, false},
		{"localhost upper case host", models.Exchange{Method: "POST", Status: 200,
			URL: "http://LOCALHOST:8080/saml/sso", RequestBody: req}, false},
		{"ipv4 loopback", models.Exchange{Method: "POST", Status: 200,
			URL: "http://127.0.0.1:8080/saml/sso", RequestBody: req}, false},
		{"ipv6 loopback", models.Exchange{Method: "POST", Status: 200,
			URL: "http://[::1]:8080/saml/sso", RequestBody: req}, false},
		{"dot-localhost subdomain", models.Exchange{Method: "POST", Status: 200,
			URL: "http://dev.localhost/saml/sso", RequestBody: req}, false},
		{"localhost as subdomain label elsewhere", models.Exchange{Method: "POST", Status: 200,
			URL: "http://localhost.evil.example.net/saml/sso", RequestBody: req}, true},
		{"notlocalhost", models.Exchange{Method: "POST", Status: 200,
			URL: "http://notlocalhost.example.net/saml/sso", RequestBody: req}, true},
	}
	for _, c := range cases {
		c.ex.IdentityLabel = "alice"
		_, got := verdicts(Analyze([]models.Exchange{c.ex}))[VerdictPlaintextHTTP]
		if got != c.want {
			t.Errorf("%s: plaintext present = %v, want %v", c.name, got, c.want)
		}
	}
	// An unsigned assertion over http earns both loud verdicts.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "http://app.example.test/saml/acs",
			RequestBody: "SAMLResponse=" + url.QueryEscape(b64(unsignedXML))},
	})
	by := verdicts(entries)
	if _, ok := by[VerdictPlaintextHTTP]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if h := by[VerdictPlaintextHTTP].Hosts; len(h) != 1 || h[0] != "app.example.test" {
		t.Fatalf("plaintext hosts = %v", h)
	}
}

func TestCoverageMetadataBoundariesAndTruncation(t *testing.T) {
	mk := func(status int, path, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: status,
			URL: "https://idp.example.test" + path, ResponseBody: body}
	}
	cases := []struct {
		name string
		ex   models.Exchange
		want bool
	}{
		{"199 metadata path", mk(199, "/saml/metadata", ""), false},
		{"200 metadata path", mk(200, "/saml/metadata", ""), true},
		{"299 metadata path", mk(299, "/saml/metadata", ""), true},
		{"300 metadata path", mk(300, "/saml/metadata", ""), false},
		{"0 metadata path", mk(0, "/saml/metadata", ""), false},
		{"upper-case metadata path", mk(200, "/SAML/METADATA", ""), true},
		{"metadata path with suffix", mk(200, "/saml/metadata.json", ""), true},
		{"descriptor body elsewhere", mk(200, "/federation", "<EntityDescriptor/>"), true},
		{"lower-case descriptor body", mk(200, "/federation", "<entitydescriptor/>"), false},
		{"plain body", mk(200, "/federation", "hello"), false},
		// Oversized bodies are scanned only up to the bound:
		// a descriptor inside the bound counts, one beyond it
		// is not seen.
		{"descriptor before bound", mk(200, "/federation",
			"<EntityDescriptor/>"+strings.Repeat("a", maxBodyScan)), true},
		{"descriptor beyond bound", mk(200, "/federation",
			strings.Repeat("a", maxBodyScan)+"<EntityDescriptor/>"), false},
		{"metadata path oversized body", mk(200, "/saml/metadata",
			strings.Repeat("a", maxBodyScan+1)), true},
	}
	for _, c := range cases {
		_, got := verdicts(Analyze([]models.Exchange{c.ex}))[VerdictMetadataServed]
		if got != c.want {
			t.Errorf("%s: metadata present = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCoverageSAMLParamsPrecedenceAndMalformed(t *testing.T) {
	page, err := url.Parse("https://app.example.test/saml/acs" +
		"?SAMLResponse=from-query&SAMLResponse=second&RelayState=%2Fquery-home&other=1")
	if err != nil {
		t.Fatal(err)
	}
	params := samlParams(page,
		"samlresponse=from-body&SAMLRequest=req-value&relaystate=%2Fbody-home&unrelated=x")
	if params["samlresponse"] != "from-query" {
		t.Errorf("query should win over body and first duplicate wins: %v", params)
	}
	if params["relaystate"] != "/query-home" {
		t.Errorf("relaystate = %q", params["relaystate"])
	}
	if params["samlrequest"] != "req-value" {
		t.Errorf("samlrequest from body = %q", params["samlrequest"])
	}
	if _, ok := params["other"]; ok {
		t.Errorf("unrelated query param collected: %v", params)
	}
	if _, ok := params["unrelated"]; ok {
		t.Errorf("unrelated body param collected: %v", params)
	}

	// Parameter names are recognised case-insensitively.
	upper, _ := url.Parse("https://app.example.test/saml/acs?SAMLRESPONSE=upper&RELAYSTATE=%2Fup")
	if params = samlParams(upper, ""); params["samlresponse"] != "upper" ||
		params["relaystate"] != "/up" {
		t.Errorf("upper-case param names = %v", params)
	}

	plain, _ := url.Parse("https://app.example.test/saml/acs")
	// A malformed pair must not lose the well-formed pairs.
	params = samlParams(plain, "SAMLResponse=abc&broken=%zz&RelayState=%2Fhome")
	if params["samlresponse"] != "abc" || params["relaystate"] != "/home" {
		t.Errorf("malformed pair poisoned params: %v", params)
	}
	// Semicolon-separated bodies are not form encoding; the
	// pair carrying the semicolon is skipped by ParseQuery.
	params = samlParams(plain, "SAMLResponse=abc;RelayState=/home")
	if len(params) != 0 {
		t.Errorf("semicolon body params = %v, want none", params)
	}
	// Duplicate body names: first value wins.
	params = samlParams(plain, "SAMLResponse=first&SAMLResponse=second")
	if params["samlresponse"] != "first" {
		t.Errorf("duplicate body param = %v", params)
	}
	if params = samlParams(plain, ""); params == nil || len(params) != 0 {
		t.Errorf("empty body params = %v", params)
	}
}

func TestCoverageSAMLParamsOversizedBody(t *testing.T) {
	plain, _ := url.Parse("https://app.example.test/saml/acs")
	// Parameter before the scan bound survives a huge tail.
	body := "SAMLResponse=early&pad=" + strings.Repeat("a", maxBodyScan)
	if got := samlParams(plain, body)["samlresponse"]; got != "early" {
		t.Errorf("early param = %q", got)
	}
	// Parameter pushed beyond the bound is not collected.
	body = "pad=" + strings.Repeat("a", maxBodyScan) + "&SAMLResponse=late"
	if _, ok := samlParams(plain, body)["samlresponse"]; ok {
		t.Errorf("param beyond scan bound was collected")
	}
	// Same through Analyze: an unsigned assertion ahead of a
	// huge padding field is still inventoried.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/saml/acs",
			RequestBody: "SAMLResponse=" + url.QueryEscape(b64(unsignedXML)) +
				"&pad=" + strings.Repeat("a", maxBodyScan)},
	})
	if _, ok := verdicts(entries)[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageDecodeSAMLTransportArtefacts(t *testing.T) {
	// The '+'/'-' characters sit mid-value, as they do in a
	// base64'd XML assertion (which starts with 'P' for '<').
	raw := append([]byte("hello!"), 0xfb, 0xef, 0xff)
	std := base64.StdEncoding.EncodeToString(raw)
	if !strings.ContainsAny(std, "+/") {
		t.Fatalf("fixture %q has no std-only characters", std)
	}
	urlSafe := base64.URLEncoding.EncodeToString(raw)
	if !strings.ContainsAny(urlSafe, "-_") {
		t.Fatalf("fixture %q has no url-safe characters", urlSafe)
	}
	hello := b64("hello world!") // 16 chars, no padding
	cases := []struct {
		name, in, want string
		ok             bool
	}{
		{"plain", hello, "hello world!", true},
		{"surrounding whitespace", "  " + hello + "\n", "hello world!", true},
		{"missing padding", strings.TrimRight(b64("hello world?"), "="), "hello world?", true},
		{"short missing padding", "QQ", "A", true},
		{"url-safe alphabet", urlSafe, string(raw), true},
		{"url-safe missing padding", strings.TrimRight(urlSafe, "="), string(raw), true},
		// A '+' that form-decoding turned into a space.
		{"space for plus", strings.ReplaceAll(std, "+", " "), string(raw), true},
		// Still percent-encoded (double-encoded in transit).
		{"percent-encoded", url.QueryEscape(std), string(raw), true},
		// Embedded newline: padding computed over the raw
		// length is wrong, the value itself still decodes.
		{"embedded newline", hello[:4] + "\n" + hello[4:], "hello world!", true},
		{"embedded carriage return", hello[:4] + "\r\n" + hello[4:], "hello world!", true},
		// Embedded tab/space: only the whitespace-stripped
		// candidate can decode.
		{"embedded tab", hello[:4] + "\t" + hello[4:], "hello world!", true},
		{"embedded space", hello[:4] + " " + hello[4:], "hello world!", true},
		{"empty", "", "", false},
		{"whitespace only", " \t\r\n ", "", false},
		{"padding only", "====", "", false},
		{"not base64", "!!!not-base64!!!", "", false},
		{"single char", "Q", "", false},
	}
	for _, c := range cases {
		got, ok := decodeSAML(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: decodeSAML(%q) = %q, %v; want %q, %v",
				c.name, c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestCoverageDecodeSAMLOversizedValue(t *testing.T) {
	// A value beyond the scan bound is truncated to a whole
	// number of base64 quanta and still decodes its prefix.
	value := b64("hello world!") + strings.Repeat("QUFB", 70000)
	if len(value) <= maxBodyScan {
		t.Fatalf("fixture too short: %d", len(value))
	}
	got, ok := decodeSAML(value)
	if !ok {
		t.Fatal("oversized value did not decode")
	}
	if !strings.HasPrefix(got, "hello world!") {
		t.Fatalf("decoded prefix = %q", got[:32])
	}
	if len(got) != maxBodyScan/4*3 {
		t.Fatalf("decoded length = %d, want %d", len(got), maxBodyScan/4*3)
	}
}

func TestCoverageAssertionAndSignatureShapes(t *testing.T) {
	cases := []struct {
		name, xml, want string // want "" means no entry
	}{
		{"bare assertion", `<Assertion ID="x"/>`, VerdictUnsignedAssertionShape},
		{"namespaced assertion", `<saml:Assertion ID="x"></saml:Assertion>`, VerdictUnsignedAssertionShape},
		{"lower-case assertion", `<assertion id="x">`, VerdictUnsignedAssertionShape},
		{"signedinfo alone", `<ds:SignedInfo><ds:Reference/></ds:SignedInfo>`, VerdictSignedAssertionShape},
		{"signature beats assertion", signedXML, VerdictSignedAssertionShape},
		{"assertion-like name", `<AssertionFoo ID="x"/>`, ""},
		{"signature-like name does not sign", `<SignatureFoo/><Assertion/>`, VerdictUnsignedAssertionShape},
		{"words without tags", `Assertion Signature SignedInfo`, ""},
		{"unrelated xml", `<Response><Status/></Response>`, ""},
	}
	for _, c := range cases {
		entries := Analyze([]models.Exchange{
			postACS("SAMLResponse=" + url.QueryEscape(b64(c.xml))),
		})
		if c.want == "" {
			if len(entries) != 0 {
				t.Errorf("%s: entries = %+v, want none", c.name, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Verdict != c.want {
			t.Errorf("%s: entries = %+v, want %s", c.name, entries, c.want)
		}
	}
	// Assertion shapes are judged only in SAMLResponse, not
	// in a SAMLRequest travelling the other way.
	entries := Analyze([]models.Exchange{
		postACS("SAMLRequest=" + url.QueryEscape(b64(unsignedXML))),
	})
	if len(entries) != 0 {
		t.Fatalf("SAMLRequest assertion entries = %+v", entries)
	}
	// Empty parameter values carry no shape.
	entries = Analyze([]models.Exchange{
		postACS("SAMLResponse=&RelayState="),
	})
	if len(entries) != 0 {
		t.Fatalf("empty params entries = %+v", entries)
	}
	// Double-encoded response: form decoding leaves a
	// percent-encoded value, which decodeSAML unwraps.
	entries = Analyze([]models.Exchange{
		postACS("SAMLResponse=" + url.QueryEscape(url.QueryEscape(b64(unsignedXML)))),
	})
	if _, ok := verdicts(entries)[VerdictUnsignedAssertionShape]; !ok {
		t.Fatalf("double-encoded entries = %+v", entries)
	}
}

func TestCoverageTemplateOfEdgeCases(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"", "/"},
		{"https://app.example.test", "/"},
		{"https://app.example.test/", "/"},
		{"://broken", "/"},
		{"https://app.example.test/%zz", "/"},
		{"https://app.example.test/saml/acs", "/saml/acs"},
		{"https://app.example.test//saml//acs//", "/saml/acs"},
		{"https://app.example.test/saml/acs?next=/evil#frag", "/saml/acs"},
		// Matrix parameters are dropped, including a segment
		// that is nothing but a matrix parameter.
		{"https://app.example.test/saml/acs;jsessionid=abc123", "/saml/acs"},
		{"https://app.example.test/saml/;jsessionid=abc123/acs", "/saml/acs"},
		{"https://app.example.test/;jsessionid=abc123", "/"},
		{"https://app.example.test/users/42/acs;v=2", "/users/{id}/acs"},
		// ID-shaped segments collapse.
		{"https://app.example.test/t/550e8400-e29b-41d4-a716-446655440000/acs",
			"/t/{id}/acs"},
		{"https://app.example.test/t/0123456789abcdef01234567/acs", "/t/{id}/acs"},
		{"https://app.example.test/t/0123456789ABCDEF01234567/acs", "/t/{id}/acs"},
		// A 24-character non-hex segment is route structure.
		{"https://app.example.test/t/not-a-hex-identifier-xyz/acs",
			"/t/not-a-hex-identifier-xyz/acs"},
	}
	for _, c := range cases {
		if got := templateOf(c.raw); got != c.want {
			t.Errorf("templateOf(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestCoverageIsIDShaped(t *testing.T) {
	cases := []struct {
		seg  string
		want bool
	}{
		{"", false},
		{"0", true},
		{"0123456789", true},
		{"12a", false},
		{"-123", false},
		{"550e8400-e29b-41d4-a716-446655440000", true},  // UUID shape
		{"550e8400e-29b-41d4-a716-446655440000", false}, // dashes misplaced, still 36
		{strings.Repeat("a", 36), false},                // 36 but no dashes
		{"0123456789abcdef01234567", true},              // 24 hex
		{"0123456789ABCDEF01234567", true},
		{"0123456789abcdef0123456g", false}, // 24 with a non-hex tail
		{"0123456789abcdef0123456", false},  // 23 hex
		{"0123456789abcdef012345678", false},
		{"acs", false},
	}
	for _, c := range cases {
		if got := isIDShaped(c.seg); got != c.want {
			t.Errorf("isIDShaped(%q) = %v, want %v", c.seg, got, c.want)
		}
	}
}

func TestCoverageDetailDefaultAndFormatting(t *testing.T) {
	// Unknown verdicts fall through to the undecodable
	// sentence rather than rendering empty.
	e := Entry{Template: "/saml/acs", Method: "POST", Verdict: "something-else",
		Identities: []string{"alice", "bob"}, Hits: 2, Statuses: []int{200, 302}}
	d := e.Detail()
	if !strings.Contains(d, "not base64-decodable") ||
		!strings.Contains(d, "alice, bob") ||
		!strings.Contains(d, "2 hit(s)") ||
		!strings.Contains(d, "[200 302]") {
		t.Fatalf("default detail = %s", d)
	}
	// A zero entry still renders its verdict sentence.
	zero := Entry{Verdict: VerdictUnsignedAssertionShape}
	if d := zero.Detail(); !strings.Contains(d, "signature-stripping") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
	// Host-bearing verdicts name the hosts; quiet verdicts
	// do not invent a host list.
	plain := Entry{Template: "/saml/acs", Method: "POST", Verdict: VerdictPlaintextHTTP,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Hosts: []string{"app.example.test"}}
	if d := plain.Detail(); !strings.Contains(d, "app.example.test") ||
		!strings.Contains(d, "plaintext http") {
		t.Fatalf("plaintext detail = %s", d)
	}
}
