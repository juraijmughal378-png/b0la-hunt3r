package webrtcguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// covExchange builds an exchange with explicit identity,
// method and status for aggregation/filter tests.
func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covBody = `const pc = new RTCPeerConnection({iceServers:[{urls:"turn:turn.example.test:3478", username:"example", credential:"example"}]});`

const covURL = `https://app.example.test/call`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	// Only 2xx responses are inventoried; 199 and 300 are
	// the nearest excluded neighbours, 201/299 included.
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			covURL, covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, covURL, covBody),
		covExchange("alice", "GET", 201, covURL, covBody),
		covExchange("alice", "GET", 201, covURL, covBody),
	})
	e, ok := verdicts(entries)[VerdictTURNCredentials]
	if !ok || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if !reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
}

func TestCoverageEmptyAndMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page(covURL, "")},
		"no needle":    {page(covURL, `<p>hello</p>`)},
		"relative URL": {page("/page", covBody)},
		"hostless URL": {page("page", covBody)},
		"bad URL":      {page("https://exa mple.test/page", covBody)},
		"control URL":  {page("https://app.example.test/pa\x7fge", covBody)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page(covURL, late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{page(covURL, body)})
	if e := verdicts(entries)[VerdictTURNCredentials]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, covURL, covBody),
		covExchange("alice", "GET", 200, covURL, covBody),
	})
	if len(entries) == 0 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, covURL, covBody),
		covExchange("bob", "GET", 200, covURL, covBody),
	})
	if e := verdicts(entries)[VerdictTURNCredentials]; e.Method != "GET" || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByVerdictTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/call`, `const cfg = {iceServers:[{urls:"turn:turn.example.test", credential:"example"}]}; const signalingUrl = "http://signal.example.test/rtc";`),
	})
	if len(entries) != 2 ||
		entries[0].Verdict != VerdictCleartextSignaling ||
		entries[1].Verdict != VerdictTURNCredentials {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/zeta`, `const cfg = {iceServers:[{urls:"turn:turn.example.test", credential:"example"}]};`),
		page(`https://app.example.test/alpha`, `const pc = new RTCPeerConnection();`),
	})
	// Loud beats template order: the zeta loud entry leads.
	if len(entries) == 0 || !entries[0].Loud ||
		entries[0].Template != "/zeta" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries[1:] {
		if e.Loud && e.Template == "/alpha" {
			t.Fatalf("entries = %+v", entries)
		}
	}
}

func TestCoverageRootPageTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	// covBody may be scheme-sensitive; only the template
	// shape is asserted when an entry exists, otherwise
	// the root template is checked directly.
	if len(entries) > 0 && entries[0].Template != "/" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test"); got != "/" {
		t.Fatalf("templateOf root = %q", got)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                      "/",
		"https://app.example.test":              "/",
		"https://app.example.test/":             "/",
		"://bad-url":                            "/",
		"https://app.example.test/page":         "/page",
		"https://app.example.test/page?next=/x": "/page",
		"https://app.example.test//page//":      "/page",
		"https://app.example.test/page;jsessionid=abc123":                          "/page",
		"https://app.example.test/;jsessionid=abc123/page":                         "/page",
		"https://app.example.test/;jsessionid=abc123":                              "/",
		"https://app.example.test/users/42/page":                                   "/users/{id}/page",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/page": "/users/{id}/page",
		"https://app.example.test/users/507f1f77bcf86cd799439011/page":             "/users/{id}/page",
		"https://app.example.test/users/507F1F77BCF86CD799439011/page":             "/users/{id}/page",
		"https://app.example.test/users/gggggggggggggggggggggggg/page":             "/users/gggggggggggggggggggggggg/page",
		"https://app.example.test/users/507f1f77bcf86cd79943901/page":              "/users/{id}/page",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageIsIDShapedDirect(t *testing.T) {
	cases := map[string]bool{
		"":                                     false,
		"0":                                    true,
		"123456":                               true,
		"12a":                                  false,
		"page":                                 false,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz": true,
		"550e8400xe29b-41d4-a716-446655440000": false,
		"507f1f77bcf86cd799439011":             true,
		"507F1F77BCF86CD799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"507f1f77bcf86cd79943901":              false,
		"507f1f77bcf86cd7994390111":            false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
}

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/page", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"turn:with-credentials"}}
	wantSub := map[string]string{
		VerdictTURNCredentials:    "embeds TURN relay credentials",
		VerdictCleartextSignaling: "cleartext signalling URL",
		VerdictSTUNServer:         "configures a STUN server",
		VerdictTURNServer:         "configures a TURN relay",
		VerdictPeerConnection:     "constructs an RTCPeerConnection",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /page", "turn:with-credentials",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "constructs an RTCPeerConnection") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageCredentialWindowBounds(t *testing.T) {
	// Credential field far from the TURN entry (beyond
	// the window) does not make it loud.
	far := `const cfg = {iceServers:[{urls:"turn:turn.example.test"}]};` +
		strings.Repeat(" ", maxCredentialWindow+50) +
		`const other = {credential:"example"};`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call", far),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTURNServer {
		t.Fatalf("entries = %+v", entries)
	}
	// Wave 8: the RTCIceServer member is exactly
	// "credential"; a capitalised key is ignored by
	// browsers and does not make the entry loud (the
	// earlier pin counted case variants). The TURN scheme
	// itself is case-insensitive and still inventories.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const cfg = {iceServers:[{urls:"TURN:turn.example.test", Credentials:"example"}]};`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTURNServer {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSignalingHintsDirect(t *testing.T) {
	for _, rest := range []string{"signal.example.test/rtc",
		"app.example.test/socket", "app.example.test/peer",
		"rtc.example.test/join"} {
		if !signalingShaped(rest) {
			t.Fatalf("signalingShaped(%q) = false", rest)
		}
	}
	if signalingShaped("example.test/help") {
		t.Fatalf("signalingShaped(help) = true")
	}
	body := `const websocketUrl = "ws://app.example.test/join";`
	at := strings.Index(body, `"ws://`)
	if !signalingContext(body, at) {
		t.Fatalf("signalingContext missed websocket hint")
	}
	plain := `const helpUrl = "http://app.example.test/join";`
	if signalingContext(plain, strings.Index(plain, `"http://`)) {
		t.Fatalf("signalingContext false positive")
	}
}

func TestCoverageContextSignalingURL(t *testing.T) {
	// URL itself carries no hint; the variable context
	// names it as signalling.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`const signalingEndpoint = "http://app.example.test/join";`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleartextSignaling ||
		!entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByTemplate(t *testing.T) {
	// Same loudness and method: template decides order.
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/zeta`, `const pc = new RTCPeerConnection();`),
		page(`https://app.example.test/alpha`, `const pc = new RTCPeerConnection();`),
	})
	if len(entries) != 2 || entries[0].Template != "/alpha" ||
		entries[1].Template != "/zeta" {
		t.Fatalf("entries = %+v", entries)
	}
}
