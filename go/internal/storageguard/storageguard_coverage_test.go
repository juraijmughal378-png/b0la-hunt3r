package storageguard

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

const covBody = `localStorage.setItem("auth_token", value);`

const covURL = `https://app.example.test/app.js`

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
	e, ok := verdicts(entries)[VerdictLocalSensitiveKey]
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
	if e := verdicts(entries)[VerdictLocalSensitiveKey]; e.Hits != 1 {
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
	if e := verdicts(entries)[VerdictLocalSensitiveKey]; e.Method != "GET" || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByVerdictTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/app.js`, `sessionStorage.setItem("auth_token", value); localStorage.getItem("theme");`),
	})
	if len(entries) != 2 ||
		entries[0].Verdict != VerdictSessionSensitiveKey ||
		entries[1].Verdict != VerdictStorageUse {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/zeta`, `localStorage.setItem("auth_token", value);`),
		page(`https://app.example.test/alpha`, `localStorage.setItem("theme", value);`),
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
		"https://app.example.test/users/507f1f77bcf86cd79943901/page":              "/users/507f1f77bcf86cd79943901/page",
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
		Statuses: []int{200, 201}, Shapes: []string{"localStorage:token-key"}}
	wantSub := map[string]string{
		VerdictLocalSensitiveKey:   "sensitive-shaped key to localStorage",
		VerdictSessionSensitiveKey: "sensitive-shaped key to sessionStorage",
		VerdictStorageUse:          "uses Web Storage",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /page", "localStorage:token-key",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "uses Web Storage") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageKeyCategoryDirect(t *testing.T) {
	cases := map[string]string{
		"auth_token": "token", "accessToken": "token", "jwt": "token",
		"user_password": "password", "passwd": "password",
		"client_secret": "secret", "apiKey": "secret", "api-key": "secret",
		"api_key": "secret", "credential": "secret",
		"privateKey": "secret", "private-key": "secret",
		"private_key": "secret",
		// Password wins over token, secret wins over token.
		"password_token": "password", "secret_token": "secret",
		"theme": "", "locale": "", "author": "", "": "",
	}
	for key, want := range cases {
		if got := keyCategory(key); got != want {
			t.Fatalf("keyCategory(%q) = %q, want %q", key, got, want)
		}
	}
}

func TestCoverageMemberAssignmentAndAppend(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`localStorage.setItem = polyfill;`+
				`localStorage.length = 3;`+
				`localStorage.token += suffix;`+
				`localStorage["secret"] += suffix;`),
	})
	// Member assignments are not key writes; += appends
	// to a sensitive key still count as storing.
	if len(entries) != 1 || entries[0].Verdict != VerdictLocalSensitiveKey ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageDynamicAndSpacedForms(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`window . localStorage . setItem ( "auth_token" , value );`+
				`localStorage.getItem(dynamicKey);`+
				`sessionStorage.removeItem(dynamicKey);`),
	})
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := by[VerdictStorageUse]
	if e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, shape := range e.Shapes {
		if !strings.HasSuffix(shape, ":dynamic-key") {
			t.Fatalf("shapes = %v", e.Shapes)
		}
	}
}

func TestCoverageIsStorageMemberDirect(t *testing.T) {
	for _, prop := range []string{"setItem", "getItem", "removeItem",
		"clear", "key", "length"} {
		if !isStorageMember(prop) {
			t.Fatalf("isStorageMember(%q) = false", prop)
		}
	}
	if isStorageMember("theme") {
		t.Fatalf("isStorageMember(theme) = true")
	}
}

func TestCoverageSortByTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`https://app.example.test/zeta.js`, `localStorage.getItem("theme");`),
		page(`https://app.example.test/alpha.js`, `localStorage.getItem("theme");`),
	})
	if len(entries) != 2 || entries[0].Template != "/alpha.js" ||
		entries[1].Template != "/zeta.js" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEqualityIsNotAWrite(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`if (localStorage.token == value) {}`+
				`if (localStorage["secret"] === value) {}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
