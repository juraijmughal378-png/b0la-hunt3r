package credentialguard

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

const covBody = `<script>navigator.credentials.get({password: true})</script>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/login", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/login", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/login", covBody),
		covExchange("alice", "GET", 201, "https://app.example.test/login", covBody),
	})
	e := verdicts(entries)[VerdictGet]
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
		"empty body":   {page("https://app.example.test/login", "")},
		"word only":    {page("https://app.example.test/login", `<p>credentials</p>`)},
		"create only":  {page("https://app.example.test/login", `<script>navigator.credentials.create({publicKey: o})</script>`)},
		"relative URL": {page("/login", covBody)},
		"hostless URL": {page("login", covBody)},
		"bad URL":      {page("https://exa mple.test/login", covBody)},
		"control URL":  {page("https://app.example.test/log\x7fin", covBody)},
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
		page("https://app.example.test/login", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
	})
	if e := verdicts(entries)[VerdictGet]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSchemeAndLoopbackMatrix(t *testing.T) {
	cases := []struct {
		rawURL string
		loud   bool
	}{
		{"https://app.example.test/login", false},
		{"http://app.example.test/login", true},
		{"http://localhost/login", false},
		{"http://app.localhost/login", false},
		{"http://127.0.0.1/login", false},
		{"http://[::1]/login", false},
		{"http://127.0.0.2/login", false}, // hardening wave 7: whole 127/8 is loopback
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page(tc.rawURL, covBody)})
		if len(entries) != 1 || entries[0].Loud != tc.loud {
			t.Fatalf("%s entries = %+v, want loud=%v", tc.rawURL, entries, tc.loud)
		}
	}
	if !isLoopbackHost("LOCALHOST") || isLoopbackHost("example.test") ||
		isLoopbackHost("") {
		t.Fatalf("isLoopbackHost edge mismatch")
	}
}

func TestCoverageGetKindCombinations(t *testing.T) {
	// One get requesting several kinds: one hit per kind.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>navigator.credentials.get({password: true, publicKey: o, `+
				`federated: {providers: ["https://app.example.test"]}})</script>`),
	})
	e := verdicts(entries)[VerdictGet]
	if e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"credentials.get:federated", "credentials.get:password",
		"credentials.get:public-key"}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
	// Generic get with a dynamic argument.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>navigator.credentials.get(opts)</script>`),
	})
	if e := verdicts(entries)[VerdictGet]; e.Shapes[0] != "credentials.get:generic" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageStoreAndConstructVariants(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
		shape   string
	}{
		{`navigator.credentials.store(new FederatedCredential({id: "u", provider: "https://idp.example.test"}))`,
			VerdictFederatedCrossOrigin, "credentials.store:federated-cross-origin"},
		{`navigator.credentials.store(new FederatedCredential({id: "u", provider: "https://app.example.test"}))`,
			VerdictFederatedCredential, "credentials.store:federated-credential"},
		{`navigator.credentials.store(cred)`,
			VerdictStore, "credentials.store:generic"},
		{`const c = new PasswordCredential({id: "u", password: "sample-value"})`,
			VerdictPasswordCredential, "construct:password-credential"},
		{`const c = new FederatedCredential({id: "u", provider: "https://app.example.test"})`,
			VerdictFederatedCredential, "construct:federated-credential"},
		{`const c = new FederatedCredential({id: "u", provider: providerUrl})`,
			VerdictFederatedCredential, "construct:federated-credential"},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/login", `<script>`+tc.body+`</script>`),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Hits != 1 || entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%s entries = %+v, want %s %s",
				tc.body, entries, tc.verdict, tc.shape)
		}
		if strings.Contains(entries[0].Detail(), "sample-value") {
			t.Fatalf("detail leaks value: %s", entries[0].Detail())
		}
	}
	// Construct after a store call is its own hit; the one
	// inside the store call is not double-counted.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>navigator.credentials.store(new PasswordCredential(form));`+
				`const c = new PasswordCredential(form)</script>`),
	})
	e := verdicts(entries)[VerdictPasswordCredential]
	if e.Hits != 2 || len(e.Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageHasCrossOriginURLDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test:443/login")
	cases := map[string]bool{
		`{providers: ["https://idp.example.test"]}`:      true,
		`{providers: ["https://app.example.test"]}`:      false,
		`{providers: ["https://APP.example.test:443"]}`:  false,
		`{providers: ["http://app.example.test"]}`:       true,
		`{providers: ["https://app.example.test:8443"]}`: true,
		`{providers: [providerUrl]}`:                     false,
		`{id: "sample-user"}`:                            false,
		`{provider: "javascript:alert(1)"}`:              false,
		``:                                               false,
	}
	for fragment, want := range cases {
		if got := hasCrossOriginURL(fragment, pageURL); got != want {
			t.Fatalf("hasCrossOriginURL(%q) = %v, want %v", fragment, got, want)
		}
	}
	lits := quotedLiterals(`{a: "x", b: 'y', c: ` + "`z`" + `, d: ` + "`${v}`" + `}`)
	if !reflect.DeepEqual(lits, []string{"x", "y", "z"}) {
		t.Fatalf("quotedLiterals = %v", lits)
	}
	args, end := callArgs(`{a: ")"})`, 0)
	if args != `{a: ")"}` || end != len(`{a: ")"})`) {
		t.Fatalf("callArgs = %q,%d", args, end)
	}
	args, end = callArgs(`opts`, 0)
	if args != `opts` || end != 4 {
		t.Fatalf("unterminated callArgs = %q,%d", args, end)
	}
}

func TestCoverageSortLoudFirstMethodVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/zeta", covBody),
		covExchange("alice", "GET", 200, "http://app.example.test/alpha", covBody),
		covExchange("alice", "GET", 200, "https://app.example.test/alpha", covBody),
	})
	if len(entries) != 3 || !entries[0].Loud || entries[1].Loud ||
		entries[2].Loud || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/login", covBody),
		covExchange("bob", "GET", 200, "https://app.example.test/login", covBody),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageRootTemplateAndDetailVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	if e := verdicts(entries)[VerdictGet]; e.Template != "/" {
		t.Fatalf("entries = %+v", entries)
	}
	base := Entry{Template: "/login", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"credentials.get:password"}}
	wantSub := map[string]string{
		VerdictInsecureContext:      "plain http",
		VerdictPasswordCredential:   "password credential",
		VerdictFederatedCrossOrigin: "cross-origin federated identity provider",
		VerdictFederatedCredential:  "federated credential",
		VerdictGet:                  "asks the browser credential vault",
		VerdictStore:                "stores a credential",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /login", "3 hit(s)",
			"alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "stores a credential") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                   "/",
		"https://app.example.test":           "/",
		"https://app.example.test/":          "/",
		"://bad-url":                         "/",
		"https://app.example.test/login?x=1": "/login",
		"https://app.example.test//login//":  "/login",
		"https://app.example.test/login;jsessionid=abc":                             "/login",
		"https://app.example.test/;jsessionid=abc/login":                            "/login",
		"https://app.example.test/;jsessionid=abc":                                  "/",
		"https://app.example.test/users/42/login":                                   "/users/{id}/login",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/login": "/users/{id}/login",
		"https://app.example.test/users/507f1f77bcf86cd799439011/login":             "/users/{id}/login",
		"https://app.example.test/users/gggggggggggggggggggggggg/login":             "/users/gggggggggggggggggggggggg/login",
		"https://app.example.test/users/507f1f77bcf86cd79943901/login":              "/users/{id}/login",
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
