package historyguard

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covBody = `<script>history.pushState({}, "", "https://evil.example.test/")</script>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/dashboard", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/dashboard", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/dashboard", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/dashboard", covBody),
	})
	e := verdicts(entries)[VerdictCrossOriginURL]
	if e.Hits != 3 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEmptyMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page("https://app.example.test/dashboard", "")},
		"no call":      {page("https://app.example.test/dashboard", `<p>history</p>`)},
		"push only":    {page("https://app.example.test/dashboard", `<script>pushState()</script>`)},
		"relative URL": {page("/dashboard", covBody)},
		"hostless URL": {page("dashboard", covBody)},
		"bad URL":      {page("https://exa mple.test/dashboard", covBody)},
		"control URL":  {page("https://app.example.test/dash\x7fboard", covBody)},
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
		page("https://app.example.test/dashboard", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", body),
	})
	if e := verdicts(entries)[VerdictCrossOriginURL]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageClassifyURLDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test:443/dashboard")
	cases := []struct {
		literal string
		verdict string
		loud    bool
		suffix  string
	}{
		{"", VerdictSameOriginURL, false, "same-origin:empty"},
		{"  ", VerdictSameOriginURL, false, "same-origin:empty"},
		{"javascript:alert(1)", VerdictJavascriptURL, true, "javascript-url"},
		{"  JaVaScRiPt:alert(1)", VerdictJavascriptURL, true, "javascript-url"},
		{"data:text/html,hi", VerdictForeignSchemeURL, true, "foreign-scheme-url"},
		{"vbscript:msgbox", VerdictForeignSchemeURL, true, "foreign-scheme-url"},
		{"https://app.example.test/x", VerdictSameOriginURL, false, "same-origin:absolute"},
		{"https://APP.example.test:443/x", VerdictSameOriginURL, false, "same-origin:absolute"},
		{"http://app.example.test/x", VerdictCrossOriginURL, true, "cross-origin:absolute"},
		{"https://app.example.test:8443/x", VerdictCrossOriginURL, true, "cross-origin:absolute"},
		{"https://evil.example.test/x", VerdictCrossOriginURL, true, "cross-origin:absolute"},
		{"https:///no-host", VerdictDynamicURL, false, "dynamic-url"},
		{"//app.example.test/x", VerdictSameOriginURL, false, "same-origin:protocol-relative"},
		{"//evil.example.test/x", VerdictCrossOriginURL, true, "cross-origin:protocol-relative"},
		{`\\evil.example.test\x`, VerdictCrossOriginURL, true, "cross-origin:protocol-relative"},
		{`/\evil.example.test/x`, VerdictCrossOriginURL, true, "cross-origin:protocol-relative"},
		{"/dashboard", VerdictSameOriginURL, false, "same-origin:relative"},
		{"dashboard", VerdictSameOriginURL, false, "same-origin:relative"},
		{"#frag", VerdictSameOriginURL, false, "same-origin:relative"},
		{"?tab=1", VerdictSameOriginURL, false, "same-origin:relative"},
	}
	for _, tc := range cases {
		verdict, loud, suffix := classifyURL(tc.literal, pageURL)
		if verdict != tc.verdict || loud != tc.loud || suffix != tc.suffix {
			t.Fatalf("classifyURL(%q) = %s,%v,%s want %s,%v,%s",
				tc.literal, verdict, loud, suffix, tc.verdict, tc.loud, tc.suffix)
		}
	}
}

func TestCoverageClassifyCallDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test/dashboard")
	cases := []struct {
		args    []string
		verdict string
	}{
		{nil, VerdictNoURL},
		{[]string{"{}"}, VerdictNoURL},
		{[]string{"{}", `""`}, VerdictNoURL},
		{[]string{"{}", `""`, "null"}, VerdictNoURL},
		{[]string{"{}", `""`, "undefined"}, VerdictNoURL},
		{[]string{"{}", `""`, "next"}, VerdictDynamicURL},
		{[]string{"{}", `""`, "'/x'"}, VerdictSameOriginURL},
		{[]string{"{}", `""`, "`/x`"}, VerdictSameOriginURL},
		{[]string{"{}", `""`, "`/x/${id}`"}, VerdictDynamicURL},
		{[]string{"{}", `""`, `"/x" + suffix`}, VerdictDynamicURL},
		{[]string{"{}", `""`, "123"}, VerdictDynamicURL},
	}
	for _, tc := range cases {
		if verdict, _, _ := classifyCall(tc.args, pageURL); verdict != tc.verdict {
			t.Fatalf("classifyCall(%v) = %s, want %s", tc.args, verdict, tc.verdict)
		}
	}
}

func TestCoverageCategorizeKeyDirect(t *testing.T) {
	cases := map[string]string{
		"password": "password", "userPassword": "password",
		"passwd": "password", "apiKey": "api-key",
		"api_key": "api-key", "x-api-key": "api-key",
		"credentialId": "credential", "accessToken": "token",
		"clientSecret": "secret", "sessionId": "session",
		"csrfToken": "token", "csrf": "csrf",
		"authorization": "auth", "auth": "auth",
		"auth_state": "auth", "auth-mode": "auth",
		"otp": "otp", "otp_code": "otp", "user_otp": "otp",
		"tab": "", "author": "", "hotp": "", "page": "",
	}
	for key, want := range cases {
		if got := categorizeKey(key); got != want {
			t.Fatalf("categorizeKey(%q) = %q, want %q", key, got, want)
		}
	}
}

func TestCoverageSensitiveKeysDedupedPerCall(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({access_token: a, refresh_token: b, `+
				`"session-id": c, tab: 1}, "", "/dashboard")</script>`),
	})
	e := verdicts(entries)[VerdictSensitiveStateKey]
	if e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"pushState:state-key:session", "pushState:state-key:token"}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
}

func TestCoverageCallArgsAndSplitDirect(t *testing.T) {
	if got := callArgs(`{a: ")", b: [1, {c: 2}]}, "", "/x")`, 0); got != `{a: ")", b: [1, {c: 2}]}, "", "/x"` {
		t.Fatalf("callArgs = %q", got)
	}
	if got := callArgs(`{}, "", "/x"`, 0); got != `{}, "", "/x"` {
		t.Fatalf("unterminated callArgs = %q", got)
	}
	if got := callArgs(`{a: 'it\'s'}, "", "/x")`, 0); got != `{a: 'it\'s'}, "", "/x"` {
		t.Fatalf("escaped callArgs = %q", got)
	}
	if got := splitTopLevel(""); got != nil {
		t.Fatalf("splitTopLevel empty = %v", got)
	}
	parts := splitTopLevel(`{a: 1, b: "x,y"}, "", [1, 2]`)
	if len(parts) != 3 || strings.TrimSpace(parts[2]) != "[1, 2]" {
		t.Fatalf("splitTopLevel = %v", parts)
	}
	if lit, ok := stringLiteral(`"/x"`); !ok || lit != "/x" {
		t.Fatalf("stringLiteral = %q,%v", lit, ok)
	}
	for _, raw := range []string{"", "x", `"/x`, "`/x/${id}`"} {
		if _, ok := stringLiteral(raw); ok {
			t.Fatalf("stringLiteral(%q) ok, want dynamic", raw)
		}
	}
}

func TestCoverageSortLoudFirstMethodVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/zeta",
			`<script>history.pushState({}, "", "/zeta")</script>`),
		covExchange("alice", "GET", 200, "https://app.example.test/alpha",
			`<script>history.pushState({}, "", "javascript:x");`+
				`history.pushState({}, "", "https://evil.example.test/")</script>`),
	})
	if len(entries) != 3 || !entries[0].Loud || !entries[1].Loud ||
		entries[2].Loud || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	// Same method/template, both loud: verdict name decides.
	if entries[0].Verdict != VerdictCrossOriginURL ||
		entries[1].Verdict != VerdictJavascriptURL {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/dashboard", covBody),
		covExchange("bob", "GET", 200, "https://app.example.test/dashboard", covBody),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageRootTemplateAndDetailVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	if e := verdicts(entries)[VerdictCrossOriginURL]; e.Template != "/" {
		t.Fatalf("entries = %+v", entries)
	}
	base := Entry{Template: "/dashboard", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"pushState:cross-origin:absolute"}}
	wantSub := map[string]string{
		VerdictCrossOriginURL:    "cross-origin URL argument",
		VerdictJavascriptURL:     "javascript: URL argument",
		VerdictForeignSchemeURL:  "non-http(s) scheme",
		VerdictSameOriginURL:     "same-origin via the History API",
		VerdictDynamicURL:        "dynamic URL argument",
		VerdictSensitiveStateKey: "sensitive-category key",
		VerdictNoURL:             "without a URL argument",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /dashboard", "3 hit(s)",
			"alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "without a URL argument") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                       "/",
		"https://app.example.test":               "/",
		"https://app.example.test/":              "/",
		"://bad-url":                             "/",
		"https://app.example.test/dashboard?x=1": "/dashboard",
		"https://app.example.test//dashboard//":  "/dashboard",
		"https://app.example.test/dashboard;jsessionid=abc":                             "/dashboard",
		"https://app.example.test/;jsessionid=abc/dashboard":                            "/dashboard",
		"https://app.example.test/;jsessionid=abc":                                      "/",
		"https://app.example.test/users/42/dashboard":                                   "/users/{id}/dashboard",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/dashboard": "/users/{id}/dashboard",
		"https://app.example.test/users/507f1f77bcf86cd799439011/dashboard":             "/users/{id}/dashboard",
		"https://app.example.test/users/gggggggggggggggggggggggg/dashboard":             "/users/gggggggggggggggggggggggg/dashboard",
		"https://app.example.test/users/507f1f77bcf86cd79943901/dashboard":              "/users/507f1f77bcf86cd79943901/dashboard",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
	if isIDShaped("") || isIDShaped("12a") ||
		!isIDShaped("550e8400-e29b-41d4-a716-446655440000") ||
		isIDShaped("550e8400xe29b-41d4-a716-446655440000") {
		t.Fatalf("isIDShaped edge mismatch")
	}
}
